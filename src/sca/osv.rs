//! Offline OSV v1 subset for explicitly supplied npm/crates.io identities and SemVer.
//! https://ossf.github.io/osv-schema/#affectedranges-events-fields
//! Only exact enumerations and recognized numeric SemVer timelines are
//! evaluated. No repository graph, registry, advisory details or URLs are
//! fetched or retained, and a match does not establish runtime reachability.
use super::{Advisory, Affected, Ecosystem, Evaluation, Event, SemverRange};
use semver::Version;
use serde_json::Value;
use std::cmp::Ordering;

const MAX_IDENTIFIER_BYTES: usize = 256;
const MAX_VERSION_BYTES: usize = 256;
const MAX_ALIASES: usize = 256;
const MAX_AFFECTED: usize = 1024;
const MAX_VERSIONS: usize = 50_000;
const MAX_RANGES: usize = 1024;
const MAX_EVENTS: usize = 4096;
const MAX_ITEMS: usize = 100_000;

pub(super) fn identifier(value: &Value) -> Result<&str, &'static str> {
    value
        .as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= MAX_IDENTIFIER_BYTES
                && s.bytes().any(|b| b.is_ascii_alphanumeric())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'-'))
        })
        .ok_or("invalid OSV identifier")
}

fn version(value: &str) -> Option<Version> {
    if value.is_empty() || value.len() > MAX_VERSION_BYTES {
        return None;
    }
    Version::parse(value).ok()
}

// The OSV timestamps are UTC RFC3339 strings. Validate the admitted shape
// without evaluating age, comparing records or retaining timestamp text.
fn utc_timestamp(value: &Value) -> bool {
    let Some(s) = value.as_str() else {
        return false;
    };
    let b = s.as_bytes();
    if !(20..=64).contains(&b.len())
        || !s.is_ascii()
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b.last() != Some(&b'Z')
    {
        return false;
    }
    if b.len() > 20
        && (b[19] != b'.' || b.len() < 22 || !b[20..b.len() - 1].iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    let digits = |part: &[u8]| {
        part.iter().try_fold(0u32, |acc, b| {
            b.is_ascii_digit().then(|| acc * 10 + u32::from(b - b'0'))
        })
    };
    let Some(year) = digits(&b[..4]) else {
        return false;
    };
    let Some(month) = digits(&b[5..7]) else {
        return false;
    };
    let Some(day) = digits(&b[8..10]) else {
        return false;
    };
    let Some(hour) = digits(&b[11..13]) else {
        return false;
    };
    let Some(minute) = digits(&b[14..16]) else {
        return false;
    };
    let Some(second) = digits(&b[17..19]) else {
        return false;
    };
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day) && hour <= 23 && minute <= 59 && second <= 60
}

struct Budget(usize);
impl Budget {
    fn charge(&mut self, n: usize) -> Result<(), &'static str> {
        self.0 = self
            .0
            .checked_add(n)
            .filter(|n| *n <= MAX_ITEMS)
            .ok_or("OSV record exceeds item limit")?;
        Ok(())
    }
}

fn transition_version(event: &Event) -> Option<&Version> {
    match event {
        Event::Introduced(v) => v.as_ref(),
        Event::Fixed(v) | Event::LastAffected(v) => Some(v),
        Event::Limit(_) => unreachable!("limits are not status transitions"),
    }
}

fn compare_transitions(a: &Event, b: &Event) -> Ordering {
    let rank = |event: &Event| match event {
        Event::Introduced(_) => 0,
        Event::Fixed(_) => 1,
        Event::LastAffected(_) => 2,
        Event::Limit(_) => unreachable!("limits are not status transitions"),
    };
    let priority = match (transition_version(a), transition_version(b)) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(a), Some(b)) => a.cmp_precedence(b),
    };
    // A one-version [introduced,last_affected] interval is well-defined.
    // Other equal-precedence transitions are rejected below rather than
    // allowing array order or build information to resolve ambiguity.
    priority.then_with(|| rank(a).cmp(&rank(b)))
}

fn same_precedence(a: &Event, b: &Event) -> bool {
    match (transition_version(a), transition_version(b)) {
        (None, None) => true,
        (Some(a), Some(b)) => a.cmp_precedence(b) == Ordering::Equal,
        _ => false,
    }
}

fn parse_events_for(
    value: &Value,
    budget: &mut Budget,
    selected: Ecosystem,
) -> Result<Option<SemverRange>, &'static str> {
    // Invalid fields/ranges are coverage gaps rather than a negative match.
    let Some(range) = value.as_object() else {
        return Ok(None);
    };
    let kind = range.get("type").and_then(Value::as_str);
    // OSV's crates.io ecosystem comparator is SemVer. Require the exact
    // canonical SemVer syntax at every endpoint; other ecosystem versions
    // and Git commit ranges remain unknown, including npm ECOSYSTEM.
    if kind != Some("SEMVER") && !(selected == Ecosystem::Cargo && kind == Some("ECOSYSTEM")) {
        return Ok(None);
    }
    let Some(raw) = range
        .get("events")
        .and_then(Value::as_array)
        .filter(|events| !events.is_empty() && events.len() <= MAX_EVENTS)
    else {
        return Ok(None);
    };
    budget.charge(raw.len())?;
    let mut transitions = Vec::new();
    let mut limits = Vec::new();
    let mut has_fixed = false;
    let mut has_last = false;
    for raw in raw {
        let Some(event) = raw.as_object().filter(|o| o.len() == 1) else {
            return Ok(None);
        };
        let Some((kind, value)) = event.iter().next() else {
            return Ok(None);
        };
        let Some(v) = value.as_str() else {
            return Ok(None);
        };
        match (kind.as_str(), v) {
            ("introduced", "0") => transitions.push(Event::Introduced(None)),
            ("limit", "*") => limits.push(Event::Limit(None)),
            ("introduced" | "fixed" | "last_affected" | "limit", _) => {
                let Some(v) = version(v) else { return Ok(None) };
                match kind.as_str() {
                    "introduced" => transitions.push(Event::Introduced(Some(v))),
                    "fixed" => {
                        has_fixed = true;
                        transitions.push(Event::Fixed(v));
                    }
                    "last_affected" => {
                        has_last = true;
                        transitions.push(Event::LastAffected(v));
                    }
                    "limit" => limits.push(Event::Limit(Some(v))),
                    _ => unreachable!(),
                }
            }
            _ => return Ok(None),
        }
    }
    if (has_fixed && has_last) || transitions.is_empty() {
        return Ok(None);
    }
    transitions.sort_by(compare_transitions);
    // Require unambiguous alternating status transitions, with an optional
    // open final interval. OSV forbids mixing fixed and last_affected in one
    // range. Do not repair inconsistent supplied event histories.
    let mut open = false;
    let mut previous: Option<&Event> = None;
    for event in &transitions {
        if let Some(prev) = previous
            && same_precedence(prev, event)
            && !matches!(
                (prev, event),
                (Event::Introduced(_), Event::LastAffected(_))
            )
        {
            return Ok(None);
        }
        match event {
            Event::Introduced(_) if !open => open = true,
            Event::Fixed(_) | Event::LastAffected(_) if open => open = false,
            _ => return Ok(None),
        }
        previous = Some(event);
    }
    // Limits are independent upper constraints (OR), not transitions.
    // Their input ordering cannot change status or the matched fix endpoint.
    transitions.extend(limits);
    Ok(Some(SemverRange {
        events: transitions,
    }))
}

fn parse_affected(
    value: &Value,
    budget: &mut Budget,
    selected: Ecosystem,
) -> Result<Option<Affected>, &'static str> {
    let row = value.as_object().ok_or("invalid OSV affected entry")?;
    let Some(package) = row.get("package") else {
        // OSV can describe a Git-only entry without a package. Do not infer
        // an npm identity from a repo URL or package URL.
        return Ok(None);
    };
    let package = package.as_object().ok_or("invalid OSV package identity")?;
    let ecosystem = package
        .get("ecosystem")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 1024)
        .ok_or("invalid OSV package ecosystem")?;
    if ecosystem != selected.display_name() {
        return Ok(None);
    }
    let name = package
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| selected.valid_name(s))
        .ok_or("unsupported selected-ecosystem advisory package identity")?;
    let mut result = Affected {
        name: selected.lookup_key(name).into_owned(),
        versions: Vec::new(),
        ranges: Vec::new(),
        unsupported: false,
        informational: if selected == Ecosystem::Cargo {
            // RustSec may supply informational advisories that are not
            // confirmed vulnerabilities (e.g. unmaintained libraries).
            match row
                .get("database_specific")
                .and_then(|v| v.get("informational"))
                .and_then(Value::as_str)
            {
                Some("unmaintained") => Some("unmaintained"),
                Some("unsound") => Some("unsound"),
                Some("notice") => Some("notice"),
                _ => None,
            }
        } else {
            None
        },
    };

    if let Some(versions) = row.get("versions") {
        match versions.as_array().filter(|v| v.len() <= MAX_VERSIONS) {
            Some(versions) => {
                budget.charge(versions.len())?;
                for v in versions {
                    // Exact enumerations preserve build metadata, as opposed
                    // to the precedence-based ranges. Never retain arbitrary
                    // strings (including Git tags or non-npm version syntax).
                    if let Some(s) = v.as_str()
                        && let Some(parsed) = version(s).filter(|parsed| parsed.to_string() == s)
                    {
                        result.versions.push(selected.version_key(&parsed));
                    } else {
                        result.unsupported = true;
                    }
                }
            }
            None => result.unsupported = true,
        }
    }
    result.versions.sort_unstable();
    result.versions.dedup();

    if let Some(ranges) = row.get("ranges") {
        match ranges.as_array().filter(|r| r.len() <= MAX_RANGES) {
            Some(ranges) => {
                budget.charge(ranges.len())?;
                for range in ranges {
                    if let Some(parsed) = parse_events_for(range, budget, selected)? {
                        result.ranges.push(parsed);
                    } else {
                        // ECOSYSTEM and GIT cannot be compared locally by
                        // assuming SemVer or treating commit hashes as versions.
                        result.unsupported = true;
                    }
                }
            }
            None => result.unsupported = true,
        }
    }
    if result.versions.is_empty() && result.ranges.is_empty() {
        result.unsupported = true;
    }
    Ok(Some(result))
}

pub(super) fn parse_for(value: &Value, selected: Ecosystem) -> Result<Advisory, &'static str> {
    let root = value.as_object().ok_or("OSV advisory must be an object")?;
    if let Some(schema) = root.get("schema_version")
        && !schema
            .as_str()
            .and_then(version)
            .is_some_and(|v| v.major == 1)
    {
        return Err("unsupported OSV schema version");
    }
    let id = identifier(root.get("id").ok_or("missing OSV advisory ID")?)?;
    // A partial supplied record can omit modified. This does not establish
    // freshness, authenticity or authoritative ordering of duplicates.
    if root.get("modified").is_some_and(|v| !utc_timestamp(v)) {
        return Err("invalid OSV modified timestamp");
    }
    let withdrawn = match root.get("withdrawn") {
        None => false,
        Some(v) if utc_timestamp(v) => true,
        Some(_) => return Err("invalid OSV withdrawn timestamp"),
    };
    let mut budget = Budget(0);
    let mut aliases = Vec::new();
    if let Some(raw) = root.get("aliases") {
        let raw = raw
            .as_array()
            .filter(|a| a.len() <= MAX_ALIASES)
            .ok_or("invalid or oversized OSV aliases")?;
        budget.charge(raw.len())?;
        for entry in raw {
            let alias = identifier(entry)?;
            if alias != id {
                aliases.push(alias.to_owned());
            }
        }
        aliases.sort_unstable();
        aliases.dedup();
    }
    let severity = match root
        .get("database_specific")
        .and_then(|v| v.get("severity"))
        .and_then(Value::as_str)
    {
        Some("LOW") => Some("low".to_owned()),
        Some("MODERATE") => Some("medium".to_owned()),
        Some("HIGH") => Some("high".to_owned()),
        Some("CRITICAL") => Some("critical".to_owned()),
        _ => None,
    };
    // A withdrawn OSV record can legitimately omit affected. Admit its
    // valid identity so a conflicting duplicate is quarantined, not matched.
    let rows: &[Value] = match root.get("affected") {
        None if withdrawn => &[],
        Some(value) => value
            .as_array()
            .filter(|a| a.len() <= MAX_AFFECTED)
            .ok_or("invalid or oversized OSV affected list")?,
        None => return Err("invalid or oversized OSV affected list"),
    };
    budget.charge(rows.len())?;
    let mut affected = Vec::new();
    for row in rows {
        if let Some(row) = parse_affected(row, &mut budget, selected)? {
            affected.push(row);
        }
    }
    Ok(Advisory {
        id: id.to_owned(),
        aliases,
        withdrawn,
        severity,
        affected,
    })
}

fn before_limits(range: &SemverRange, version: &Version) -> bool {
    let mut has_limit = false;
    for event in &range.events {
        if let Event::Limit(limit) = event {
            has_limit = true;
            if limit
                .as_ref()
                .is_none_or(|v| version.cmp_precedence(v) == Ordering::Less)
            {
                return true;
            }
        }
    }
    // Implicit infinity only when no explicit limit exists.
    !has_limit
}

fn evaluate_range(range: &SemverRange, version: &Version, result: &mut Evaluation) {
    if !before_limits(range, version) {
        return;
    }
    let mut in_interval = false;
    for event in &range.events {
        match event {
            Event::Introduced(start) => {
                in_interval = start
                    .as_ref()
                    .is_none_or(|v| version.cmp_precedence(v) != Ordering::Less);
            }
            Event::Fixed(end) => {
                if in_interval && version.cmp_precedence(end) == Ordering::Less {
                    result.affected = true;
                    result.fixed.push(end.to_string());
                }
                in_interval = false;
            }
            Event::LastAffected(end) => {
                if in_interval && version.cmp_precedence(end) != Ordering::Greater {
                    result.affected = true;
                }
                in_interval = false;
            }
            Event::Limit(_) => {}
        }
    }
    // An open interval has no explicit fix endpoint.
    result.affected |= in_interval;
}

pub(super) fn evaluate_for(
    affected: &Affected,
    version: &Version,
    selected: Ecosystem,
) -> Evaluation {
    let exact = affected
        .versions
        .binary_search(&selected.version_key(version))
        .is_ok();
    let mut result = Evaluation {
        affected: exact,
        unknown: affected.unsupported && !exact,
        fixed: Vec::new(),
    };
    for range in &affected.ranges {
        evaluate_range(range, version, &mut result);
    }
    result.fixed.sort_unstable();
    result.fixed.dedup();
    result
}

#[cfg(test)]
fn parse(value: &Value) -> Result<Advisory, &'static str> {
    parse_for(value, Ecosystem::Npm)
}
#[cfg(test)]
fn evaluate(affected: &Affected, version: &Version) -> Evaluation {
    evaluate_for(affected, version, Ecosystem::Npm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture(versions: Value, ranges: Value) -> Affected {
        let advisory = parse(&json!({
            "schema_version":"1.7.0",
            "id":"OSV-TEST-1",
            "affected":[{"package":{"ecosystem":"npm","name":"@sample/package"},"versions":versions,"ranges":ranges}]
        })).unwrap();
        advisory.affected.into_iter().next().unwrap()
    }

    fn eval(item: &Affected, version: &str) -> Evaluation {
        evaluate(item, &Version::parse(version).unwrap())
    }

    fn expect(item: &Affected, version: &str, affected: bool, unknown: bool, fixed: &[&str]) {
        let result = eval(item, version);
        assert_eq!(
            (result.affected, result.unknown),
            (affected, unknown),
            "version {version}"
        );
        assert_eq!(result.fixed, fixed);
    }

    #[test]
    fn semver_precedence_prereleases_build_and_zero_sentinel() {
        let item = fixture(
            json!([]),
            json!([{"type":"SEMVER","events":[
                {"fixed":"1.0.0+fixed-build"},{"introduced":"0"}
            ]}]),
        );
        expect(&item, "0.0.0-alpha", true, false, &["1.0.0+fixed-build"]);
        expect(&item, "1.0.0-rc.2", true, false, &["1.0.0+fixed-build"]);
        expect(&item, "1.0.0+another-build", false, false, &[]);
        expect(&item, "1.0.1-alpha", false, false, &[]);
        let item = fixture(
            json!([]),
            json!([{"type":"SEMVER","events":[
                {"introduced":"1.0.0-beta.2"},{"fixed":"1.0.0-beta.11"}
            ]}]),
        );
        expect(&item, "1.0.0-beta.2+local", true, false, &["1.0.0-beta.11"]);
        expect(&item, "1.0.0-beta.10", true, false, &["1.0.0-beta.11"]);
        expect(&item, "1.0.0-beta.11", false, false, &[]);
    }

    #[test]
    fn exact_enumerations_keep_build_identity_and_override_unsupported_ranges() {
        let item = fixture(
            json!(["1.0.0+build-a", "1.0.0+build-a", "2.0.0"]),
            json!([
                {"type":"ECOSYSTEM","events":[{"introduced":"0"}]},
                {"type":"GIT","repo":"https://example.invalid/omitted","events":[{"introduced":"0"}]}
            ]),
        );
        expect(&item, "1.0.0+build-a", true, false, &[]);
        expect(&item, "1.0.0+build-b", false, true, &[]);
        expect(&item, "1.0.0", false, true, &[]);
        expect(&item, "2.0.0", true, false, &[]);
        assert_eq!(item.versions.len(), 2);
    }

    #[test]
    fn reintroduced_ranges_report_only_the_matched_interval_fix() {
        let item = fixture(
            json!([]),
            json!([
                {"type":"SEMVER","events":[
                    {"introduced":"3.0.0"},{"fixed":"4.0.0"},
                    {"fixed":"2.0.0"},{"introduced":"1.0.0"}
                ]},
                {"type":"SEMVER","events":[{"introduced":"5.0.0"}]}
            ]),
        );
        expect(&item, "0.9.9", false, false, &[]);
        expect(&item, "1.0.0", true, false, &["2.0.0"]);
        expect(&item, "2.0.0", false, false, &[]);
        expect(&item, "3.1.0", true, false, &["4.0.0"]);
        expect(&item, "4.0.0", false, false, &[]);
        expect(&item, "5.0.0", true, false, &[]);
    }

    #[test]
    fn last_affected_is_inclusive_and_single_version_is_not_a_fix() {
        let item = fixture(
            json!([]),
            json!([{"type":"SEMVER","events":[
                {"last_affected":"2.0.0"},{"introduced":"2.0.0+build"}
            ]}]),
        );
        expect(&item, "2.0.0", true, false, &[]);
        expect(&item, "2.0.0+different", true, false, &[]);
        expect(&item, "2.0.0-rc.1", false, false, &[]);
        expect(&item, "2.0.1", false, false, &[]);
    }

    #[test]
    fn limits_are_exclusive_or_and_star_is_infinity() {
        let item = fixture(
            json!([]),
            json!([{"type":"SEMVER","events":[
                {"limit":"1.0.0"},{"introduced":"0"},{"limit":"3.0.0"}
            ]}]),
        );
        expect(&item, "1.0.0", true, false, &[]);
        expect(&item, "2.9.9", true, false, &[]);
        expect(&item, "3.0.0", false, false, &[]);
        let item = fixture(
            json!([]),
            json!([{"type":"SEMVER","events":[
                {"introduced":"0"},{"limit":"1.0.0"},{"limit":"*"}
            ]}]),
        );
        expect(&item, "123.0.0", true, false, &[]);
        let item = fixture(
            json!([]),
            json!([{"type":"SEMVER","events":[
                {"introduced":"1.0.0"},{"fixed":"9.0.0"},{"limit":"2.0.0"}
            ]}]),
        );
        expect(&item, "1.5.0", true, false, &["9.0.0"]);
        expect(&item, "2.0.0", false, false, &[]);
    }

    #[test]
    fn malformed_timelines_are_unknown_not_clean_and_valid_sibling_survives() {
        for events in [
            json!([]),
            json!([{"fixed":"1.0.0"}]),
            json!([{"introduced":"v1.0.0"}]),
            json!([{"introduced":"0","fixed":"2.0.0"}]),
            json!([{"introduced":"1.0.0"},{"fixed":"1.0.0+build"}]),
            json!([{"introduced":"0"},{"fixed":"1.0.0"},{"introduced":"2.0.0"},{"last_affected":"3.0.0"}]),
            json!([{"introduced":"0"},{"introduced":"1.0.0"}]),
            json!([{"introduced":"0"},{"limit":"2.*"}]),
            json!([{"introduced":"0"},{"unexpected":"2.0.0"}]),
        ] {
            let item = fixture(json!([]), json!([{"type":"SEMVER","events":events}]));
            expect(&item, "1.0.0", false, true, &[]);
        }
        let item = fixture(
            json!([]),
            json!([
                {"type":"SEMVER","events":[{"introduced":"bad"}]},
                {"type":"SEMVER","events":[{"introduced":"2.0.0"},{"fixed":"3.0.0"}]}
            ]),
        );
        expect(&item, "1.0.0", false, true, &[]);
        expect(&item, "2.1.0", true, true, &["3.0.0"]);
    }

    #[test]
    fn malformed_enumeration_or_oversized_range_does_not_establish_a_negative() {
        let item = fixture(
            json!(["1.2.3", "not-an-npm-semver", 7]),
            json!([{"type":"SEMVER","events":vec![json!({"introduced":"0"});MAX_EVENTS+1]}]),
        );
        expect(&item, "1.2.3", true, false, &[]);
        expect(&item, "1.2.4", false, true, &[]);
        let item = fixture(json!([]), json!([]));
        expect(&item, "1.0.0", false, true, &[]);
        assert!(
            parse(&json!({
                "id":"OSV-TEST","aliases":vec!["CVE-2026-1234"; MAX_ALIASES+1],"affected":[]
            }))
            .is_err()
        );
    }

    #[test]
    fn only_safe_public_metadata_and_npm_identity_are_retained() {
        let value = json!({
            "id":"OSV-TEST-2","modified":"2026-01-01T00:00:00.123Z",
            "withdrawn":"2026-02-01T00:00:00Z",
            "aliases":["GHSA-abcd-efgh-ijkl","CVE-2026-1234","CVE-2026-1234"],
            "database_specific":{"severity":"MODERATE","raw":"PRIVATE-DATABASE"},
            "summary":"PRIVATE-DESCRIPTION","details":"PRIVATE-DETAIL",
            "references":[{"url":"https://example.invalid/PRIVATE"}],
            "affected":[
                {"package":{"ecosystem":"PyPI","name":"@sample/package"},"versions":["PRIVATE-NON-NPM"]},
                {"ranges":[{"type":"GIT","repo":"https://example.invalid/PRIVATE"}]},
                {"package":{"ecosystem":"npm","name":"@sample/package","purl":"PRIVATE-PURL"},"versions":["1.0.0"]}
            ]
        });
        let advisory = parse(&value).unwrap();
        assert!(advisory.withdrawn);
        assert_eq!(advisory.aliases, ["CVE-2026-1234", "GHSA-abcd-efgh-ijkl"]);
        assert_eq!(advisory.severity.as_deref(), Some("medium"));
        assert_eq!(advisory.affected.len(), 1);
        assert!(!format!("{advisory:?}").contains("PRIVATE"));
        for malformed in [
            json!({"id":"https://example.invalid/PRIVATE","affected":[]}),
            json!({"id":"OSV-TEST","aliases":["private/alias"],"affected":[]}),
            json!({"id":"OSV-TEST","aliases":{},"affected":[]}),
            json!({"id":"OSV-TEST","withdrawn":true,"affected":[]}),
            json!({"id":"OSV-TEST","withdrawn":"2026-02-30T00:00:00Z","affected":[]}),
            json!({"id":"OSV-TEST","schema_version":"2.0.0","affected":[]}),
            json!({"id":"OSV-TEST","affected":[{"package":{"ecosystem":"npm","name":"*"}}]}),
        ] {
            assert!(parse(&malformed).is_err());
        }
        let severity = parse(
            &json!({"id":"OSV-TEST","affected":[],"database_specific":{"severity":"PRIVATE"}}),
        )
        .unwrap();
        assert_eq!(severity.severity, None);
    }
}
