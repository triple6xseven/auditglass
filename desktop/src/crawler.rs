//! Read-only navigation inventory of an explicitly owned local development site.
//! No authentication, script execution, query generation, form submissions,
//! redirects, external links, or vulnerability verdicts.
use crate::html_navigation::{LinkExtractor, Mode, path_allowed};
use serde::Serialize;
use std::{
    collections::{HashSet, VecDeque},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use url::Url;

pub const MAX_PAGES: usize = 32;
pub const MAX_DEPTH: usize = 4;
const MAX_BODY: u64 = 512 * 1024;
const BUDGET: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct Options {
    pub port: u16,
    pub path: String,
    pub max_pages: usize,
    pub max_depth: usize,
    pub owned: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Html,
    NonHtml,
    HttpStatus,
    BodyUnavailable,
    TransportError,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Page {
    pub path: String,
    pub depth: usize,
    pub status: Option<u16>,
    pub state: State,
    pub links: Vec<String>,
    pub skipped_links: usize,
    pub links_truncated: bool,
    pub base_unsupported: bool,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Report {
    pub schema: u32,
    pub pages: Vec<Page>,
    /// Discovered but not fetched because the page/depth/time budget ended.
    pub pending_paths: Vec<String>,
    pub cancelled: bool,
    pub deadline_reached: bool,
    /// An inventory is never proof of complete application coverage.
    pub traversal_exhausted: bool,
}

impl Options {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.owned {
            return Err("Confirm that this is your own local development site.");
        }
        if self.port == 0 || !path_allowed(&self.path) {
            return Err("Use a nonzero 127.0.0.1 port and a simple absolute path.");
        }
        if !(1..=MAX_PAGES).contains(&self.max_pages) || self.max_depth > MAX_DEPTH {
            return Err("Invalid traversal page or depth budget.");
        }
        Ok(())
    }
}

fn fetch(
    agent: &ureq::Agent,
    origin: &Url,
    path: String,
    depth: usize,
    extractor: &LinkExtractor,
) -> Page {
    let mut page = Page {
        path,
        depth,
        status: None,
        state: State::TransportError,
        links: Vec::new(),
        skipped_links: 0,
        links_truncated: false,
        base_unsupported: false,
    };
    // Only admitted paths, on the immutable numeric loopback origin.
    let mut url = origin.clone();
    url.set_path(&page.path);
    let Ok(mut response) = agent.get(url.as_str()).header("Connection", "close").call() else {
        return page;
    };
    let status = response.status().as_u16();
    page.status = Some(status);
    if !(200..300).contains(&status) {
        page.state = State::HttpStatus;
        return page;
    }
    let headers = response.headers();
    let content_type = headers.get("content-type").and_then(|v| v.to_str().ok());
    if !content_type.is_some_and(|v| {
        v.split(';')
            .next()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("text/html"))
    }) {
        page.state = State::NonHtml;
        return page;
    }
    page.state = State::BodyUnavailable;
    // UTF-8 only; no lossy transcoding that could invent links.
    let Ok(bytes) = response
        .body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_vec()
    else {
        return page;
    };
    let Ok(body) = std::str::from_utf8(&bytes) else {
        return page;
    };
    page.state = State::Html;
    let extracted = extractor.extract(&url, body, Mode::Path);
    page.links = extracted.links;
    page.skipped_links = extracted.skipped_links;
    page.links_truncated = extracted.links_truncated;
    page.base_unsupported = extracted.base_unsupported;
    page
}

/// Enumerate actual anchor navigations in breadth-first order. One request per
/// unique admitted path, one origin, no session state and no retries.
pub fn run(options: &Options, cancel: &AtomicBool) -> Result<Report, &'static str> {
    options.validate()?;
    let origin = Url::parse(&format!("http://127.0.0.1:{}/", options.port))
        .map_err(|_| "invalid local origin")?;
    let extractor = LinkExtractor::new()?;
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .proxy(None)
            .max_redirects(0)
            .save_redirect_history(false)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(3)))
            .max_response_header_size(64 * 1024)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .user_agent("AuditGlass-Crawl/0.13 (local development inventory)")
            .accept_encoding("")
            .build(),
    );
    let mut report = Report {
        schema: 1,
        ..Report::default()
    };
    let mut queue = VecDeque::from([(options.path.clone(), 0)]);
    let mut seen = HashSet::from([options.path.clone()]);
    let start = Instant::now();
    while let Some((path, depth)) = queue.pop_front() {
        report.cancelled = cancel.load(Ordering::Acquire);
        report.deadline_reached = start.elapsed() >= BUDGET;
        if depth > options.max_depth
            || report.pages.len() >= options.max_pages
            || report.cancelled
            || report.deadline_reached
        {
            report.pending_paths.push(path);
            report
                .pending_paths
                .extend(queue.into_iter().map(|(p, _)| p));
            break;
        }
        let page = fetch(&agent, &origin, path, depth, &extractor);
        for link in &page.links {
            if seen.insert(link.clone()) {
                queue.push_back((link.clone(), depth + 1));
            }
        }
        report.pages.push(page);
        // Gentle sequential pacing on an owned development server.
        if !queue.is_empty() {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    report.traversal_exhausted = !report.cancelled
        && !report.deadline_reached
        && report.pending_paths.is_empty()
        && report
            .pages
            .iter()
            .all(|p| p.state == State::Html && !p.links_truncated && !p.base_unsupported);
    agent.shutdown();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancelled_before_start_has_no_requests() {
        let options = Options {
            port: 1,
            path: "/".into(),
            max_pages: 2,
            max_depth: 1,
            owned: true,
        };
        let report = run(&options, &AtomicBool::new(true)).unwrap();
        assert!(report.cancelled);
        assert!(report.pages.is_empty());
        assert_eq!(report.pending_paths, ["/"]);
        assert!(!report.traversal_exhausted);
    }
}
