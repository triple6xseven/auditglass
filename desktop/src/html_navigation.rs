//! Pure HTML navigation extraction shared by live development inventory and
//! user-selected offline page exports. Never performs I/O or executes HTML.
use scraper::{ElementRef, Html, Selector};
use serde::Serialize;
use std::collections::HashSet;
use url::Url;

const MAX_PATH: usize = 1024;
const MAX_LINKS: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Path,
    ExportedHashRoute,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LinkResult {
    pub links: Vec<String>,
    pub skipped_links: usize,
    pub links_truncated: bool,
    pub base_unsupported: bool,
}

pub(crate) fn path_allowed(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && path.len() <= MAX_PATH
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.~".contains(&b))
        && !path.split('/').any(|p| matches!(p, "." | ".."))
}

pub(crate) fn export_route_allowed(route: &str) -> bool {
    route.len() <= MAX_PATH
        && match route.split_once('#') {
            Some((path, hash)) => path_allowed(path) && path_allowed(hash),
            None => path_allowed(route),
        }
}

pub(crate) fn exported_url(origin: &Url, route: &str) -> Option<Url> {
    if !export_route_allowed(route) {
        return None;
    }
    let mut url = origin.clone();
    if let Some((path, fragment)) = route.split_once('#') {
        url.set_path(path);
        url.set_fragment(Some(fragment));
    } else {
        url.set_path(route);
        url.set_fragment(None);
    }
    Some(url)
}

pub(crate) fn link_path(page: &Url, href: &str, mode: Mode) -> Option<String> {
    let href = href.trim();
    if href.is_empty()
        || (href.starts_with('#') && !(mode == Mode::ExportedHashRoute && href.starts_with("#/")))
        || href.len() > MAX_PATH
        || href
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'\\' | b'?' | b'%' | b'@'))
    {
        return None;
    }
    let link = page.join(href).ok()?;
    if link.origin() != page.origin()
        || link.query().is_some()
        || !link.username().is_empty()
        || link.password().is_some()
        || !path_allowed(link.path())
    {
        return None;
    }
    if mode == Mode::ExportedHashRoute
        && let Some(fragment) = link.fragment()
        && fragment.starts_with('/')
    {
        let route = format!("{}#{fragment}", link.path());
        return export_route_allowed(&route).then_some(route);
    }
    Some(link.path().to_owned())
}

fn in_template(element: &ElementRef<'_>) -> bool {
    element
        .ancestors()
        .filter_map(ElementRef::wrap)
        .any(|e| e.value().name() == "template")
}

pub(crate) struct LinkExtractor {
    anchor: Selector,
    base: Selector,
}

impl LinkExtractor {
    pub(crate) fn new() -> Result<Self, &'static str> {
        Ok(Self {
            anchor: Selector::parse("a[href], area[href]")
                .map_err(|_| "invalid internal selector")?,
            base: Selector::parse("base[href]").map_err(|_| "invalid internal selector")?,
        })
    }

    pub(crate) fn extract(&self, url: &Url, body: &str, mode: Mode) -> LinkResult {
        let mut result = LinkResult::default();
        let document = Html::parse_document(body);
        let resolved_base;
        let url = if let Some(element) = document.select(&self.base).find(|e| !in_template(e)) {
            let href = element.value().attr("href").unwrap_or_default();
            let admitted = if href.trim().is_empty() {
                Some(url.clone())
            } else {
                link_path(url, href, Mode::Path).and_then(|path| url.join(&path).ok())
            };
            let Some(admitted) = admitted else {
                result.base_unsupported = true;
                return result;
            };
            resolved_base = admitted;
            &resolved_base
        } else {
            url
        };
        let mut seen = HashSet::new();
        for (index, el) in document.select(&self.anchor).enumerate() {
            if index == MAX_LINKS {
                result.links_truncated = true;
                break;
            }
            if in_template(&el)
                || (mode == Mode::Path
                    && el.value().attr("rel").is_some_and(|r| {
                        r.split_ascii_whitespace()
                            .any(|s| s.eq_ignore_ascii_case("nofollow"))
                    }))
            {
                result.skipped_links += 1;
                continue;
            }
            match el
                .value()
                .attr("href")
                .and_then(|href| link_path(url, href, mode))
            {
                Some(path) if seen.insert(path.clone()) => result.links.push(path),
                Some(_) => (),
                None => result.skipped_links += 1,
            }
        }
        result
    }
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
            assert_eq!(
                link_path(&page, link, Mode::Path).as_deref(),
                Some(expected)
            );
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
            assert_eq!(link_path(&page, link, Mode::Path), None);
        }
    }

    #[test]
    fn html_parser_does_not_invent_links_in_script_and_comments() {
        let url = Url::parse("http://127.0.0.1:8080/").unwrap();
        let result=LinkExtractor::new().unwrap().extract(&url,"<script>const s='<a href=/fake>'</script><!-- <a href=/fake2> --><template><a href=/fake3>inert</a></template><a HREF='/one'>1</a><a href=/one#s>dup</a><a href=/two rel=nofollow>2</a><area href=/three>",Mode::Path);
        assert_eq!(result.links, ["/one", "/three"]);
        assert_eq!(result.skipped_links, 2);
    }

    #[test]
    fn resolves_local_base_and_reports_foreign_base() {
        let url = Url::parse("http://127.0.0.1:8080/a").unwrap();
        let extractor = LinkExtractor::new().unwrap();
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
            let result = extractor.extract(&url, markup, Mode::Path);
            assert_eq!(result.links, expected);
            assert_eq!(result.base_unsupported, unsupported);
        }
    }

    #[test]
    fn hash_routes_distinct_only_in_offline_mode() {
        let origin = Url::parse("https://example.invalid/").unwrap();
        let page = exported_url(&origin, "/app#/home").unwrap();
        assert_eq!(
            link_path(&page, "#/settings", Mode::ExportedHashRoute).as_deref(),
            Some("/app#/settings")
        );
        assert_eq!(
            link_path(&page, "/app#/other", Mode::ExportedHashRoute).as_deref(),
            Some("/app#/other")
        );
        assert_eq!(link_path(&page, "#section", Mode::ExportedHashRoute), None);
        assert_eq!(link_path(&page, "#/settings", Mode::Path), None);
        assert_eq!(
            link_path(&page, "/app#/other", Mode::Path).as_deref(),
            Some("/app")
        );
        for bad in [
            "/app#/../x",
            "/app#/x?secret=1",
            "/app#ordinary",
            "/app#/x#y",
        ] {
            assert!(!export_route_allowed(bad));
        }
    }
}
