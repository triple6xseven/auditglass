//! Offline graph of explicitly paired HTML exports and route labels.
//! The origin is a string for URL resolution only. No sockets or hidden file
//! discovery; the graph never contains original HTML, queries, or local paths.
use crate::html_navigation::{LinkExtractor, LinkResult, Mode, export_route_allowed, exported_url};
use auditglass::artifact;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use url::Url;

pub const MAX_EXPORTS: usize = 64;
const MAX_EXPORT_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug)]
pub struct Export {
    pub route: String,
    pub file: PathBuf,
}

#[derive(Clone, Debug)]
pub struct Options {
    pub origin: String,
    pub entry: String,
    pub exports: Vec<Export>,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Parsed,
    Unavailable,
    Cancelled,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Page {
    pub route: String,
    pub state: State,
    #[serde(flatten)]
    pub navigation: LinkResult,
    pub incoming: usize,
    /// Reached in the supplied export graph, not in the real application.
    pub reachable: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Missing {
    pub route: String,
    pub linked_from: usize,
    pub linked_from_reachable: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Report {
    pub schema: u32,
    pub entry: String,
    pub pages: Vec<Page>,
    pub missing_exports: Vec<Missing>,
    pub edges: usize,
    pub parsed: usize,
    pub reachable_exports: usize,
    pub cancelled: bool,
    /// Only the admitted observed links in the supplied files are covered.
    pub all_observed_routes_supplied: bool,
}

fn parse_origin(origin: &str) -> Result<Url, &'static str> {
    if origin.len() > 2048
        || origin.bytes().any(|b| {
            b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'\\' | b'%' | b'@')
        })
    {
        return Err("Supply a simple HTTP(S) origin for offline resolution.");
    }
    let url = Url::parse(origin).map_err(|_| "Supply a valid HTTP(S) origin.")?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("Supply an HTTP(S) origin without path, query or credentials.");
    }
    Ok(url)
}

impl Options {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.admit().map(|_| ())
    }
    fn admit(&self) -> Result<Url, &'static str> {
        let origin = parse_origin(&self.origin)?;
        if !(1..=MAX_EXPORTS).contains(&self.exports.len()) {
            return Err("Select one to 64 HTML exports.");
        }
        let mut routes = BTreeSet::new();
        for entry in &self.exports {
            if !export_route_allowed(&entry.route) || !routes.insert(entry.route.as_str()) {
                return Err("Each route must be simple, absolute and unique.");
            }
            artifact::validate_path(&entry.file)?;
        }
        if !routes.contains(self.entry.as_str()) {
            return Err("The entry route must be among the selected exports.");
        }
        Ok(origin)
    }
}

/// All file association is explicit. Sort by route for stable output regardless
/// of selection order. Each file is read and parsed once per assigned route.
pub fn run(options: &Options, cancel: &AtomicBool) -> Result<Report, &'static str> {
    let origin = options.admit()?;
    let extractor = LinkExtractor::new()?;
    let mut exports: Vec<_> = options.exports.iter().collect();
    exports.sort_unstable_by(|a, b| a.route.cmp(&b.route));
    let mut pages = Vec::with_capacity(exports.len());
    let mut cancelled = false;
    for export in exports {
        cancelled |= cancel.load(Ordering::Acquire);
        let mut page = Page {
            route: export.route.clone(),
            state: State::Cancelled,
            navigation: LinkResult::default(),
            incoming: 0,
            reachable: false,
        };
        if !cancelled {
            page.state = State::Unavailable;
            if let Ok(html) = artifact::read_text(&export.file, MAX_EXPORT_BYTES) {
                let url = exported_url(&origin, &export.route).ok_or("invalid admitted route")?;
                page.navigation = extractor.extract(&url, &html, Mode::ExportedHashRoute);
                page.state = State::Parsed;
            }
        }
        pages.push(page);
    }
    Ok(graph(options.entry.clone(), pages, cancelled))
}

fn graph(entry: String, mut pages: Vec<Page>, cancelled: bool) -> Report {
    let index: BTreeMap<_, _> = pages
        .iter()
        .enumerate()
        .map(|(i, p)| (p.route.clone(), i))
        .collect();
    let mut incoming = vec![0usize; pages.len()];
    let mut adjacency = vec![Vec::new(); pages.len()];
    let mut edges = 0;
    for (i, page) in pages.iter().enumerate() {
        for link in &page.navigation.links {
            edges += 1;
            if let Some(&j) = index.get(link) {
                incoming[j] += 1;
                adjacency[i].push(j);
            }
        }
    }
    let root = index[&entry];
    let mut reached = vec![false; pages.len()];
    reached[root] = true;
    let mut pending = VecDeque::from([root]);
    while let Some(i) = pending.pop_front() {
        for &j in &adjacency[i] {
            if !reached[j] {
                reached[j] = true;
                pending.push_back(j);
            }
        }
    }
    let mut missing = BTreeMap::<String, Missing>::new();
    let mut parsed = 0;
    for (i, page) in pages.iter_mut().enumerate() {
        page.incoming = incoming[i];
        page.reachable = reached[i];
        parsed += usize::from(page.state == State::Parsed);
        for link in &page.navigation.links {
            if !index.contains_key(link) {
                let info = missing.entry(link.clone()).or_insert_with(|| Missing {
                    route: link.clone(),
                    linked_from: 0,
                    linked_from_reachable: false,
                });
                info.linked_from += 1;
                info.linked_from_reachable |= reached[i];
            }
        }
    }
    let all_observed_routes_supplied = parsed == pages.len()
        && missing.is_empty()
        && !cancelled
        && pages
            .iter()
            .all(|p| !p.navigation.links_truncated && !p.navigation.base_unsupported);
    Report {
        schema: 1,
        entry,
        pages,
        missing_exports: missing.into_values().collect(),
        edges,
        parsed,
        reachable_exports: reached.iter().filter(|&&b| b).count(),
        cancelled,
        all_observed_routes_supplied,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn page(route: &str, links: &[&str], state: State) -> Page {
        Page {
            route: route.into(),
            state,
            navigation: LinkResult {
                links: links.iter().map(|s| s.to_string()).collect(),
                ..LinkResult::default()
            },
            incoming: 0,
            reachable: false,
        }
    }
    #[test]
    fn distinguishes_cycles_missing_unreadable_and_disconnected() {
        let report = graph(
            "/".into(),
            vec![
                page("/", &["/a", "/missing"], State::Parsed),
                page("/a", &["/", "/unreadable"], State::Parsed),
                page("/orphan", &["/missing", "/other"], State::Parsed),
                page("/unreadable", &[], State::Unavailable),
            ],
            false,
        );
        assert_eq!(report.edges, 6);
        assert_eq!(report.parsed, 3);
        assert_eq!(report.reachable_exports, 3);
        assert_eq!(
            report.pages.iter().map(|p| p.incoming).collect::<Vec<_>>(),
            [1, 1, 0, 1]
        );
        assert_eq!(
            report.missing_exports,
            [
                Missing {
                    route: "/missing".into(),
                    linked_from: 2,
                    linked_from_reachable: true
                },
                Missing {
                    route: "/other".into(),
                    linked_from: 1,
                    linked_from_reachable: false
                },
            ]
        );
        assert!(!report.all_observed_routes_supplied);
    }
    #[test]
    fn accepts_complete_cycle_and_rejects_partial_link_extraction() {
        let mut pages = vec![
            page("/", &["/a"], State::Parsed),
            page("/a", &["/"], State::Parsed),
        ];
        assert!(graph("/".into(), pages.clone(), false).all_observed_routes_supplied);
        pages[0].navigation.links_truncated = true;
        assert!(!graph("/".into(), pages, false).all_observed_routes_supplied);
    }
    #[test]
    fn origin_is_pure_and_explicit() {
        for value in ["https://example.invalid", "http://127.0.0.1:8080/"] {
            assert!(parse_origin(value).is_ok());
        }
        for value in [
            "file:///tmp/x",
            "https://u:p@example.invalid/",
            "https://example.invalid/a",
            "https://example.invalid/?x=1",
            "https://example.invalid/#x",
        ] {
            assert!(parse_origin(value).is_err());
        }
    }
    #[test]
    fn invalid_associations_rejected_before_file_access() {
        let options = Options {
            origin: "https://example.invalid".into(),
            entry: "/".into(),
            exports: vec![
                Export {
                    route: "/".into(),
                    file: "no-such-file".into(),
                },
                Export {
                    route: "/".into(),
                    file: "also-missing".into(),
                },
            ],
        };
        assert!(run(&options, &AtomicBool::new(false)).is_err());
    }
}
