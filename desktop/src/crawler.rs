//! Read-only navigation inventory of an explicitly owned local development site.
//! No authentication, script execution, query generation, form submissions,
//! redirects, external links, or vulnerability verdicts.
use scraper::{ElementRef, Html, Selector};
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
const MAX_PATH: usize = 1024;
const MAX_LINKS: usize = 128;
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

fn path_allowed(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && path.len() <= MAX_PATH
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.~".contains(&b))
        && !path.split('/').any(|p| matches!(p, "." | ".."))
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

fn link_path(page: &Url, href: &str) -> Option<String> {
    let href = href.trim();
    if href.is_empty()
        || href.starts_with('#')
        || href.len() > MAX_PATH
        || href
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'\\' | b'?' | b'%' | b'@'))
    {
        return None;
    }
    let mut link = page.join(href).ok()?;
    if link.origin() != page.origin()
        || link.query().is_some()
        || !link.username().is_empty()
        || link.password().is_some()
        || !path_allowed(link.path())
    {
        return None;
    }
    link.set_fragment(None);
    Some(link.path().to_owned())
}

fn in_template(element: &ElementRef<'_>) -> bool {
    element
        .ancestors()
        .filter_map(ElementRef::wrap)
        .any(|e| e.value().name() == "template")
}

fn links(url: &Url, body: &str, page: &mut Page, anchor: &Selector, base: &Selector) {
    let document = Html::parse_document(body);
    // The first declared base governs browser-relative link resolution. A base
    // outside the admitted origin/path subset is reported, not guessed.
    let resolved_base;
    let url = if let Some(element) = document.select(base).find(|e| !in_template(e)) {
        let href = element.value().attr("href").unwrap_or_default();
        let admitted = if href.trim().is_empty() {
            Some(url.clone())
        } else {
            link_path(url, href).and_then(|path| url.join(&path).ok())
        };
        let Some(admitted) = admitted else {
            page.base_unsupported = true;
            return;
        };
        resolved_base = admitted;
        &resolved_base
    } else {
        url
    };
    let mut seen = HashSet::new();
    for (index, el) in document.select(anchor).enumerate() {
        if index == MAX_LINKS {
            page.links_truncated = true;
            break;
        }
        if in_template(&el)
            || el.value().attr("rel").is_some_and(|r| {
                r.split_ascii_whitespace()
                    .any(|s| s.eq_ignore_ascii_case("nofollow"))
            })
        {
            page.skipped_links += 1;
            continue;
        }
        match el
            .value()
            .attr("href")
            .and_then(|href| link_path(url, href))
        {
            Some(path) if seen.insert(path.clone()) => page.links.push(path),
            Some(_) => (),
            None => page.skipped_links += 1,
        }
    }
}

fn fetch(
    agent: &ureq::Agent,
    origin: &Url,
    path: String,
    depth: usize,
    anchor: &Selector,
    base: &Selector,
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
    links(&url, body, &mut page, anchor, base);
    page
}

/// Enumerate actual anchor navigations in breadth-first order. One request per
/// unique admitted path, one origin, no session state and no retries.
pub fn run(options: &Options, cancel: &AtomicBool) -> Result<Report, &'static str> {
    options.validate()?;
    let origin = Url::parse(&format!("http://127.0.0.1:{}/", options.port))
        .map_err(|_| "invalid local origin")?;
    let anchor = Selector::parse("a[href], area[href]").map_err(|_| "invalid internal selector")?;
    let base = Selector::parse("base[href]").map_err(|_| "invalid internal selector")?;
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
            .user_agent("AuditGlass-Crawl/0.12 (local development inventory)")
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
        let page = fetch(&agent, &origin, path, depth, &anchor, &base);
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
    fn resolves_only_simple_same_origin_links() {
        let page = Url::parse("http://127.0.0.1:8080/a/b").unwrap();
        for (link, expected) in [
            ("../c", "/c"),
            ("/abc#section", "/abc"),
            ("d", "/a/d"),
            ("http://127.0.0.1:8080/x", "/x"),
        ] {
            assert_eq!(link_path(&page, link).as_deref(), Some(expected));
        }
        for link in [
            "#section",
            "/x?k=v",
            "/%2f",
            "https://127.0.0.1:8080/x",
            "//127.0.0.1:9999/x",
            "//example.invalid/x",
            "javascript:x",
            "mailto:a@b",
            "/a\\b",
        ] {
            assert_eq!(link_path(&page, link), None);
        }
    }
    #[test]
    fn html_parser_does_not_invent_links_in_script_and_comments() {
        let url = Url::parse("http://127.0.0.1:8080/").unwrap();
        let mut page = Page {
            path: "/".into(),
            depth: 0,
            status: Some(200),
            state: State::Html,
            links: vec![],
            skipped_links: 0,
            links_truncated: false,
            base_unsupported: false,
        };
        links(
            &url,
            "<script>const s='<a href=/fake>'</script><!-- <a href=/fake2> --><template><a href=/fake3>inert</a></template><a HREF='/one'>1</a><a href=/one#s>dup</a><a href=/two rel=nofollow>2</a><area href=/three>",
            &mut page,
            &Selector::parse("a[href], area[href]").unwrap(),
            &Selector::parse("base[href]").unwrap(),
        );
        assert_eq!(page.links, ["/one", "/three"]);
        assert_eq!(page.skipped_links, 2);
    }
    #[test]
    fn resolves_local_base_and_reports_foreign_base() {
        let url = Url::parse("http://127.0.0.1:8080/a").unwrap();
        let anchor = Selector::parse("a[href], area[href]").unwrap();
        let base = Selector::parse("base[href]").unwrap();
        for (markup, expected, unsupported) in [
            (
                "<base href='/docs/'><a href='guide'>guide</a>",
                vec!["/docs/guide"],
                false,
            ),
            (
                "<base href='https://example.invalid/'><a href='guide'>guide</a>",
                vec![],
                true,
            ),
        ] {
            let mut page = Page {
                path: "/a".into(),
                depth: 0,
                status: Some(200),
                state: State::Html,
                links: vec![],
                skipped_links: 0,
                links_truncated: false,
                base_unsupported: false,
            };
            links(&url, markup, &mut page, &anchor, &base);
            assert_eq!(page.links, expected);
            assert_eq!(page.base_unsupported, unsupported);
        }
    }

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
