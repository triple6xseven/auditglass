//! Admission of the offline Site Map v1 normalized report. Recompute the
//! export graph from admitted links before discarding adjacency and missing
//! route identities. A saved bundle retains only aggregate counts, selected
//! route summaries and a result digest; its structural checks do not prove
//! that the original graph or actual application is authentic or complete.

use super::{MapSummary, RouteSummary, route_allowed};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_PAGES: usize = 64;
const MAX_LINKS: usize = 128;
const MAX_EDGES: usize = MAX_PAGES * MAX_LINKS;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Parsed,
    Unavailable,
    Cancelled,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            Self::Parsed => "parsed",
            Self::Unavailable => "unavailable",
            Self::Cancelled => "cancelled",
        }
    }

    fn parse(name: &str) -> Result<Self, &'static str> {
        match name {
            "parsed" => Ok(Self::Parsed),
            "unavailable" => Ok(Self::Unavailable),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err("unrecognized map route state"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page<'a> {
    route: &'a str,
    state: State,
    #[serde(borrow)]
    links: Vec<&'a str>,
    skipped_links: usize,
    links_truncated: bool,
    base_unsupported: bool,
    incoming: usize,
    reachable: bool,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Missing<'a> {
    route: &'a str,
    linked_from: usize,
    linked_from_reachable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMap<'a> {
    schema: u32,
    entry: &'a str,
    #[serde(borrow)]
    pages: Vec<Page<'a>>,
    #[serde(borrow)]
    missing_exports: Vec<Missing<'a>>,
    edges: usize,
    parsed: usize,
    reachable_exports: usize,
    cancelled: bool,
    all_observed_routes_supplied: bool,
}

fn validate_flags(state: State, truncated: bool, base: bool) -> Result<(), &'static str> {
    if (state != State::Parsed && (truncated || base)) || (base && truncated) {
        return Err("inconsistent map navigation coverage flags");
    }
    Ok(())
}

fn validate_page(page: &Page<'_>) -> Result<(), &'static str> {
    if !route_allowed(page.route)
        || page.links.len() > MAX_LINKS
        || page.skipped_links > MAX_LINKS - page.links.len()
    {
        return Err("invalid map page route or navigation bounds");
    }
    validate_flags(page.state, page.links_truncated, page.base_unsupported)?;
    // The v1 extractor emits no admitted or skipped links for an unavailable
    // or cancelled page, or when it returns early on an unsupported base.
    if (page.state != State::Parsed || page.base_unsupported)
        && (!page.links.is_empty() || page.skipped_links != 0)
    {
        return Err("unassessed map page contains navigation observations");
    }
    if page.links_truncated && page.links.is_empty() && page.skipped_links == 0 {
        return Err("truncated map page lacks any observed navigation candidates");
    }
    let mut links = BTreeSet::new();
    if page
        .links
        .iter()
        .any(|link| !route_allowed(link) || !links.insert(*link))
    {
        return Err("invalid or duplicate map link");
    }
    Ok(())
}

pub(super) fn parse(value: &Value) -> Result<MapSummary, &'static str> {
    // Check collection cardinality before deserializing borrowed structures.
    // The enclosing bundle parser has an independent raw JSON byte/node cap.
    let pages = value
        .get("pages")
        .and_then(Value::as_array)
        .ok_or("map pages array required")?;
    let missing = value
        .get("missing_exports")
        .and_then(Value::as_array)
        .ok_or("map missing exports array required")?;
    if !(1..=MAX_PAGES).contains(&pages.len()) || missing.len() > MAX_EDGES {
        return Err("map report exceeds page or missing export limit");
    }
    for page in pages {
        if !page
            .get("links")
            .and_then(Value::as_array)
            .is_some_and(|links| links.len() <= MAX_LINKS)
        {
            return Err("map page links array missing or outside allowed bounds");
        }
    }
    let raw = RawMap::deserialize(value).map_err(|_| "invalid map report shape")?;
    if raw.schema != 1 || !route_allowed(raw.entry) {
        return Err("invalid map report schema or entry route");
    }
    let n = raw.pages.len();
    let mut index = BTreeMap::new();
    let mut previous = None;
    let mut parsed = 0;
    let mut cancelled = false;
    for (i, page) in raw.pages.iter().enumerate() {
        validate_page(page)?;
        if previous.is_some_and(|route| route >= page.route) {
            return Err("map pages must be sorted and unique");
        }
        previous = Some(page.route);
        index.insert(page.route, i);
        // Site map v1 sorts exports, then latches cancellation before every
        // subsequent page. Thus cancelled pages must form a suffix.
        if cancelled && page.state != State::Cancelled {
            return Err("inconsistent map page cancellation order");
        }
        cancelled |= page.state == State::Cancelled;
        parsed += usize::from(page.state == State::Parsed);
    }
    let root = *index
        .get(raw.entry)
        .ok_or("map entry is not a supplied route")?;

    let mut edges = 0;
    let mut inbound = vec![0usize; n];
    let mut adjacency = vec![Vec::new(); n];
    for (i, page) in raw.pages.iter().enumerate() {
        for &link in &page.links {
            edges += 1;
            if let Some(&j) = index.get(link) {
                inbound[j] += 1;
                adjacency[i].push(j);
            }
        }
    }
    let mut reachable = vec![false; n];
    reachable[root] = true;
    let mut pending = VecDeque::from([root]);
    while let Some(i) = pending.pop_front() {
        for &j in &adjacency[i] {
            if !reachable[j] {
                reachable[j] = true;
                pending.push_back(j);
            }
        }
    }
    let reachable_exports = reachable.iter().filter(|&&reached| reached).count();

    let mut missing = BTreeMap::<&str, Missing<'_>>::new();
    for (i, page) in raw.pages.iter().enumerate() {
        if page.incoming != inbound[i] || page.reachable != reachable[i] {
            return Err("map route counts or reachability do not match supplied links");
        }
        for &link in &page.links {
            if !index.contains_key(link) {
                let info = missing.entry(link).or_insert(Missing {
                    route: link,
                    linked_from: 0,
                    linked_from_reachable: false,
                });
                info.linked_from += 1;
                info.linked_from_reachable |= reachable[i];
            }
        }
    }
    // Equality against the regenerated, sorted missing list also validates
    // every route, uniqueness, inbound count and reachability claim there.
    if missing.len() != raw.missing_exports.len()
        || !missing.values().eq(raw.missing_exports.iter())
    {
        return Err("map missing export list does not match supplied links");
    }
    let all_observed_routes_supplied = parsed == n
        && missing.is_empty()
        && !cancelled
        && raw
            .pages
            .iter()
            .all(|p| !p.links_truncated && !p.base_unsupported);
    if raw.edges != edges
        || raw.parsed != parsed
        || raw.reachable_exports != reachable_exports
        || raw.cancelled != cancelled
        || raw.all_observed_routes_supplied != all_observed_routes_supplied
    {
        return Err("map report totals or coverage do not match supplied links");
    }

    let summary = MapSummary {
        entry: raw.entry.to_owned(),
        routes: raw
            .pages
            .iter()
            .enumerate()
            .map(|(i, page)| RouteSummary {
                route: page.route.to_owned(),
                state: page.state.name().to_owned(),
                incoming: inbound[i],
                reachable: reachable[i],
                links_truncated: page.links_truncated,
                base_unsupported: page.base_unsupported,
            })
            .collect(),
        missing_exports: missing.len(),
        edges,
        parsed,
        reachable_exports,
        cancelled,
        all_observed_routes_supplied,
    };
    validate_summary(&summary)?;
    Ok(summary)
}

/// A bundle omits links and individual missing exports by design. Validate
/// count and state invariants that remain independently checkable; the
/// digest and summary alone cannot replay the original adjacency or BFS.
pub(super) fn validate_summary(summary: &MapSummary) -> Result<(), &'static str> {
    let n = summary.routes.len();
    if !(1..=MAX_PAGES).contains(&n)
        || !route_allowed(&summary.entry)
        || summary.edges > MAX_EDGES
        || summary.missing_exports > MAX_EDGES
    {
        return Err("invalid normalized map summary bounds");
    }
    let mut previous: Option<&str> = None;
    let mut cancelled = false;
    let mut parsed = 0usize;
    let mut reached = 0usize;
    let mut productive = 0usize;
    let mut productive_unreachable = 0usize;
    let mut incoming = 0usize;
    let mut fully_observed = true;
    let mut entry = None;
    for route in &summary.routes {
        if !route_allowed(&route.route)
            || previous.is_some_and(|r| r >= route.route.as_str())
            || route.incoming > n
        {
            return Err("invalid, duplicate or unsorted normalized map route");
        }
        previous = Some(&route.route);
        let state = State::parse(&route.state)?;
        validate_flags(state, route.links_truncated, route.base_unsupported)?;
        if cancelled && state != State::Cancelled {
            return Err("inconsistent normalized map cancellation order");
        }
        cancelled |= state == State::Cancelled;
        parsed += usize::from(state == State::Parsed);
        reached += usize::from(route.reachable);
        fully_observed &= !route.links_truncated && !route.base_unsupported;
        incoming += route.incoming;
        let produces_links = state == State::Parsed && !route.base_unsupported;
        productive += usize::from(produces_links);
        productive_unreachable += usize::from(produces_links && !route.reachable);
        if route.route == summary.entry {
            if !route.reachable {
                return Err("normalized map entry must be reachable");
            }
            entry = Some(produces_links);
        } else if route.reachable && route.incoming == 0 {
            return Err("reachable non-entry map route has no incoming edge");
        }
    }
    let entry = entry.ok_or("normalized map entry is not a supplied route")?;
    if (!entry && reached != 1)
        || reached > incoming + 1
        || summary.routes.iter().any(|r| {
            r.incoming > productive || (!r.reachable && r.incoming > productive_unreachable)
        })
        || summary.edges > productive * MAX_LINKS
        || incoming > summary.edges
    {
        return Err("inconsistent normalized map reachability or edge bounds");
    }
    let missing_edges = summary.edges - incoming;
    if summary.missing_exports > missing_edges
        || missing_edges > summary.missing_exports * productive
    {
        return Err("inconsistent normalized map missing edge counts");
    }
    let complete = parsed == n && summary.missing_exports == 0 && !cancelled && fully_observed;
    if summary.parsed != parsed
        || summary.reachable_exports != reached
        || summary.cancelled != cancelled
        || summary.all_observed_routes_supplied != complete
    {
        return Err("inconsistent normalized map totals or coverage");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn page(route: &str, state: &str, links: &[&str], incoming: usize, reachable: bool) -> Value {
        json!({"route":route,"state":state,"links":links,"skipped_links":0,
          "links_truncated":false,"base_unsupported":false,"incoming":incoming,"reachable":reachable})
    }

    fn sample() -> Value {
        json!({"schema":1,"entry":"/","pages":[
            page("/","parsed",&["/missing-a","/a"],1,true),
            page("/a","parsed",&["/","/unavailable"],1,true),
            page("/disconnected","parsed",&["/missing-b","/missing-a"],0,false),
            page("/unavailable","unavailable",&[],1,true)
        ],"missing_exports":[
            {"route":"/missing-a","linked_from":2,"linked_from_reachable":true},
            {"route":"/missing-b","linked_from":1,"linked_from_reachable":false}
        ],"edges":6,"parsed":3,"reachable_exports":3,"cancelled":false,"all_observed_routes_supplied":false})
    }

    fn single() -> Value {
        json!({"schema":1,"entry":"/app#/home","pages":[page("/app#/home","parsed",&[],0,true)],
            "missing_exports":[],"edges":0,"parsed":1,"reachable_exports":1,"cancelled":false,"all_observed_routes_supplied":true})
    }

    #[test]
    fn raw_graph_recomputed_and_only_normalized_route_summary_retained() {
        let result = parse(&sample()).unwrap();
        assert_eq!(
            (
                result.edges,
                result.missing_exports,
                result.parsed,
                result.reachable_exports
            ),
            (6, 2, 3, 3)
        );
        assert_eq!(
            result
                .routes
                .iter()
                .map(|r| (r.incoming, r.reachable))
                .collect::<Vec<_>>(),
            [(1, true), (1, true), (0, false), (1, true)]
        );
        let output = serde_json::to_string(&result).unwrap();
        assert!(!output.contains("/missing-a") && !output.contains("/missing-b"));
        assert!(!output.contains("skipped_links"));
        assert!(validate_summary(&result).is_ok());
        assert!(parse(&single()).unwrap().all_observed_routes_supplied);
    }

    #[test]
    fn maximum_graph_and_skipped_links_preserve_producer_semantics() {
        // All 64 supplied pages refer to all supplied pages (including
        // themselves) and identical 64 absent routes. This is the actual
        // maximum declared edge count with bounded distinct links per page.
        let routes: Vec<_> = (0..MAX_PAGES).map(|i| format!("/p{i:02}")).collect();
        let absent: Vec<_> = (0..MAX_PAGES).map(|i| format!("/absent{i:02}")).collect();
        let links: Vec<_> = routes.iter().chain(&absent).map(String::as_str).collect();
        assert_eq!(links.len(), MAX_LINKS);
        let pages: Vec<_> = routes
            .iter()
            .map(|r| page(r, "parsed", &links, MAX_PAGES, true))
            .collect();
        let missing: Vec<_> = absent
            .iter()
            .map(|r| json!({"route":r,"linked_from":MAX_PAGES,"linked_from_reachable":true}))
            .collect();
        let raw = json!({"schema":1,"entry":routes[0],"pages":pages,"missing_exports":missing,"edges":MAX_EDGES,"parsed":MAX_PAGES,"reachable_exports":MAX_PAGES,"cancelled":false,"all_observed_routes_supplied":false});
        let result = parse(&raw).unwrap();
        assert_eq!(result.routes.len(), MAX_PAGES);
        assert_eq!(result.edges, MAX_EDGES);
        assert_eq!(result.missing_exports, MAX_PAGES);
        assert!(validate_summary(&result).is_ok());

        // Producer coverage describes only admitted observed links. Skipped
        // out-of-scope anchors need not make that bounded statement false.
        let mut raw = single();
        raw["pages"][0]["skipped_links"] = json!(MAX_LINKS);
        assert!(parse(&raw).unwrap().all_observed_routes_supplied);
    }

    #[test]
    fn rejects_forged_graph_totals_reachability_and_missing_list_claims() {
        for (field, bad) in [
            ("edges", json!(5)),
            ("parsed", json!(4)),
            ("reachable_exports", json!(4)),
            ("cancelled", json!(true)),
            ("all_observed_routes_supplied", json!(true)),
            ("schema", json!(2)),
            ("entry", json!("/absent")),
        ] {
            let mut raw = sample();
            raw[field] = bad;
            assert!(parse(&raw).is_err());
        }
        let mut raw = sample();
        raw["pages"][1]["incoming"] = json!(2);
        assert!(parse(&raw).is_err());
        let mut raw = sample();
        raw["pages"][2]["reachable"] = json!(true);
        assert!(parse(&raw).is_err());
        let mut raw = sample();
        raw["missing_exports"][0]["linked_from"] = json!(1);
        assert!(parse(&raw).is_err());
        let mut raw = sample();
        raw["missing_exports"][1]["linked_from_reachable"] = json!(true);
        assert!(parse(&raw).is_err());
        let mut raw = sample();
        raw["missing_exports"].as_array_mut().unwrap().swap(0, 1);
        assert!(parse(&raw).is_err());
        let mut raw = sample();
        raw["pages"][0]["links"] = json!(["/a", "/a"]);
        assert!(parse(&raw).is_err());
    }

    #[test]
    fn exact_shape_and_navigation_boundaries_fail_closed() {
        for route in [
            "https://example.invalid/",
            "//host",
            "/a?private=1",
            "/%2e",
            "/a/../b",
            "/app#anchor",
            "/app#/a#b",
        ] {
            let mut raw = single();
            raw["entry"] = json!(route);
            raw["pages"][0]["route"] = json!(route);
            assert!(!parse(&raw).unwrap_err().contains("private"));
        }
        for field in [
            "schema",
            "entry",
            "pages",
            "missing_exports",
            "edges",
            "parsed",
            "reachable_exports",
            "cancelled",
            "all_observed_routes_supplied",
        ] {
            let mut raw = single();
            raw.as_object_mut().unwrap().remove(field);
            assert!(parse(&raw).is_err());
        }
        for field in [
            "route",
            "state",
            "links",
            "skipped_links",
            "links_truncated",
            "base_unsupported",
            "incoming",
            "reachable",
        ] {
            let mut raw = single();
            raw["pages"][0].as_object_mut().unwrap().remove(field);
            assert!(parse(&raw).is_err());
        }
        let mut raw = single();
        raw["pages"][0]["unknown"] = json!("private-canary");
        assert!(!parse(&raw).unwrap_err().contains("private-canary"));
        let mut raw = sample();
        raw["missing_exports"][0]["unknown"] = json!("x");
        assert!(parse(&raw).is_err());
        let mut raw = single();
        raw["pages"][0]["links"] = json!(vec!["/a"; MAX_LINKS + 1]);
        assert!(parse(&raw).is_err());
        let mut raw = sample();
        raw["pages"][0]["skipped_links"] = json!(MAX_LINKS - 1);
        assert!(parse(&raw).is_err());
        let mut raw = single();
        raw["pages"] = json!(vec![page("/", "parsed", &[], 0, true); MAX_PAGES + 1]);
        assert!(parse(&raw).is_err());
        let mut raw = sample();
        raw["pages"].as_array_mut().unwrap().swap(1, 2);
        assert!(parse(&raw).is_err());
    }

    #[test]
    fn missing_unavailable_cancelled_and_partial_coverage_do_not_imply_completeness() {
        let mut raw = single();
        raw["pages"][0]["base_unsupported"] = json!(true);
        assert!(parse(&raw).is_err());
        raw["all_observed_routes_supplied"] = json!(false);
        assert!(!parse(&raw).unwrap().all_observed_routes_supplied);
        raw["pages"][0]["links_truncated"] = json!(true);
        assert!(parse(&raw).is_err());
        let mut raw = single();
        raw["pages"][0]["links_truncated"] = json!(true);
        raw["pages"][0]["skipped_links"] = json!(MAX_LINKS);
        raw["all_observed_routes_supplied"] = json!(false);
        assert!(!parse(&raw).unwrap().all_observed_routes_supplied);
        let mut raw = single();
        raw["pages"][0]["state"] = json!("cancelled");
        raw["parsed"] = json!(0);
        raw["all_observed_routes_supplied"] = json!(false);
        raw["cancelled"] = json!(true);
        let result = parse(&raw).unwrap();
        assert!(
            result.cancelled && !result.all_observed_routes_supplied && result.routes[0].reachable
        );
        let mut raw = sample();
        raw["pages"][0]["state"] = json!("unavailable");
        assert!(parse(&raw).is_err());
        raw["pages"][0]["state"] = json!("cancelled");
        raw["pages"][0]["links"] = json!([]);
        assert!(parse(&raw).is_err());
    }

    #[test]
    fn persisted_summary_rejects_checkable_count_and_state_inconsistencies() {
        let good = parse(&sample()).unwrap();
        let mut bad = good.clone();
        bad.edges = 2;
        assert!(validate_summary(&bad).is_err());
        let mut bad = good.clone();
        bad.missing_exports = 0;
        assert!(validate_summary(&bad).is_err());
        let mut bad = good.clone();
        bad.routes[2].incoming = 2;
        bad.edges += 2;
        assert!(validate_summary(&bad).is_err());
        let mut bad = good.clone();
        bad.routes[1].incoming = 0;
        assert!(validate_summary(&bad).is_err());
        let mut bad = good.clone();
        bad.routes[0].state = "unavailable".into();
        bad.parsed -= 1;
        assert!(validate_summary(&bad).is_err());
        let mut bad = good.clone();
        bad.routes[0].reachable = false;
        bad.reachable_exports -= 1;
        assert!(validate_summary(&bad).is_err());
        let mut bad = good.clone();
        bad.routes[1].incoming = 4;
        bad.edges += 3;
        assert!(validate_summary(&bad).is_err());
        let mut bad = good.clone();
        bad.routes[3].links_truncated = true;
        assert!(validate_summary(&bad).is_err());
        let mut bad = good;
        bad.all_observed_routes_supplied = true;
        assert!(validate_summary(&bad).is_err());
    }
}
