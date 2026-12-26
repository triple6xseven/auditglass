//! Deterministic differences between two snapshots of observations.
//!
//! Absence in a later snapshot is not proof of remediation; the later
//! evidence might be incomplete, changed, or taken under different conditions.
//! Explicit response-header coverage markers further identify one-sided
//! observations that cannot be compared. Findings retain only IDs and
//! severities, and IOC changes are counts only.

use crate::{Severity, snapshot::Snapshot};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub id: String,
    pub before: Option<Severity>,
    pub after: Option<Severity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Comparison {
    pub schema: u32,
    pub case_id: String,
    pub added: Vec<Change>,
    pub not_observed: Vec<Change>,
    /// A one-sided observation whose other snapshot explicitly lacks relevant coverage.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_comparable: Vec<Change>,
    pub severity_changed: Vec<Change>,
    pub unchanged: usize,
    pub indicators_added: usize,
    pub indicators_not_observed: usize,
    pub indicators_unchanged: usize,
}

const REDACTED: &str = "header.projection-redacted";
const LIMITED: &str = "header.projection-limited";
const TYPE_UNKNOWN: &str = "doc.type-unknown";
const COOKIE_UNPARSED: &str = "cookie.unparsed";

/// Coverage concerns are explicit observations, not guessed from an absent
/// artifact, a case label, or a gap in finding IDs. Presence of any marker
/// is enough to conservatively limit comparisons regardless of its severity.
#[derive(Clone, Copy)]
struct HeaderCoverage {
    redacted: bool,
    limited: bool,
    document_type_unknown: bool,
    cookie_unparsed: bool,
}

impl HeaderCoverage {
    fn from_snapshot(snapshot: &Snapshot) -> Self {
        let findings = &snapshot.findings;
        Self {
            redacted: findings.contains_key(REDACTED),
            limited: findings.contains_key(LIMITED),
            document_type_unknown: findings.contains_key(TYPE_UNKNOWN),
            cookie_unparsed: findings.contains_key(COOKIE_UNPARSED),
        }
    }

    fn excludes(self, id: &str) -> bool {
        // Never hide the markers themselves. They convey changes in evidence
        // coverage, even when one side's normal header analysis was limited.
        if matches!(id, REDACTED | LIMITED | TYPE_UNKNOWN | COOKIE_UNPARSED) {
            return false;
        }
        let cookie = id.starts_with("cookie.");
        let document_embedding = matches!(id, "doc.csp" | "doc.framing");

        (self.limited
            && (cookie
                || id.starts_with("hsts.")
                || id.starts_with("mime.")
                || id.starts_with("doc.")))
            || (self.redacted && (cookie || document_embedding))
            || (self.document_type_unknown
                && (document_embedding || id.starts_with("doc.referrer")))
            || (self.cookie_unparsed && cookie)
    }
}

impl Comparison {
    fn one_sided(
        &mut self,
        id: &str,
        before: Option<Severity>,
        after: Option<Severity>,
        opposite_coverage: HeaderCoverage,
    ) {
        let change = Change {
            id: id.to_owned(),
            before,
            after,
        };
        if opposite_coverage.excludes(id) {
            self.not_comparable.push(change);
        } else if before.is_some() {
            self.not_observed.push(change);
        } else {
            self.added.push(change);
        }
    }
}

/// Compare observations under the same opaque case label. Each findings
/// category is sorted by ID. A comparison does not imply risk, exploit
/// status, cause, or whether the underlying system actually changed.
pub fn compare(before: &Snapshot, after: &Snapshot) -> Result<Comparison, &'static str> {
    if before.case_id != after.case_id {
        return Err("snapshot case IDs differ");
    }

    crate::scope::validate_case_id(&before.case_id)?;

    let indicators_unchanged = before.indicators.intersection(&after.indicators).count();
    let mut result = Comparison {
        schema: 1,
        case_id: before.case_id.clone(),
        added: Vec::new(),
        not_observed: Vec::new(),
        not_comparable: Vec::new(),
        severity_changed: Vec::new(),
        unchanged: 0,
        indicators_added: after.indicators.len() - indicators_unchanged,
        indicators_not_observed: before.indicators.len() - indicators_unchanged,
        indicators_unchanged,
    };

    let before_coverage = HeaderCoverage::from_snapshot(before);
    let after_coverage = HeaderCoverage::from_snapshot(after);

    // Merge the already ordered finding maps in one pass. No sorting,
    // secondary index, or ID allocation is needed for unchanged observations.
    let mut previous = before.findings.iter();
    let mut current = after.findings.iter();
    let mut p = previous.next();
    let mut c = current.next();
    loop {
        match (p, c) {
            (Some((pid, ps)), Some((cid, cs))) if pid == cid => {
                if ps == cs {
                    result.unchanged += 1;
                } else {
                    result.severity_changed.push(Change {
                        id: pid.clone(),
                        before: Some(*ps),
                        after: Some(*cs),
                    });
                }
                p = previous.next();
                c = current.next();
            }
            (Some((pid, ps)), Some((cid, _))) if pid < cid => {
                result.one_sided(pid, Some(*ps), None, after_coverage);
                p = previous.next();
            }
            (_, Some((cid, cs))) => {
                result.one_sided(cid, None, Some(*cs), before_coverage);
                c = current.next();
            }
            (Some((pid, ps)), None) => {
                result.one_sided(pid, Some(*ps), None, after_coverage);
                p = previous.next();
            }
            (None, None) => break,
        }
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Severity::{High, Info, Low, Medium};

    fn snapshot(case_id: &str, observations: &[(&str, Severity)], indicators: &[&str]) -> Snapshot {
        Snapshot {
            case_id: case_id.to_owned(),
            findings: observations
                .iter()
                .map(|(id, severity)| ((*id).to_owned(), *severity))
                .collect(),
            indicators: indicators.iter().map(|value| (*value).to_owned()).collect(),
        }
    }

    fn change(id: &str, before: Option<Severity>, after: Option<Severity>) -> Change {
        Change {
            id: id.to_owned(),
            before,
            after,
        }
    }

    #[test]
    fn compares_sorted_observation_sets() {
        let before = snapshot(
            "CASE-1",
            &[("z", Low), ("a", High), ("m", Info), ("k", Medium)],
            &["ip:192.0.2.1", "domain:example.invalid"],
        );
        let after = snapshot(
            "CASE-1",
            &[
                ("n", High),
                ("b", Info),
                ("m", Info),
                ("k", Low),
                ("zz", Medium),
            ],
            &["ip:192.0.2.2", "domain:example.invalid"],
        );
        let report = compare(&before, &after).unwrap();
        assert_eq!(report.schema, 1);
        assert_eq!(report.case_id, "CASE-1");
        assert_eq!(
            report.added,
            [
                change("b", None, Some(Info)),
                change("n", None, Some(High)),
                change("zz", None, Some(Medium)),
            ]
        );
        assert_eq!(
            report.not_observed,
            [change("a", Some(High), None), change("z", Some(Low), None)]
        );
        assert_eq!(
            report.severity_changed,
            [change("k", Some(Medium), Some(Low))]
        );
        assert_eq!(report.unchanged, 1);
        assert!(report.not_comparable.is_empty());
        assert_eq!(report.indicators_added, 1);
        assert_eq!(report.indicators_not_observed, 1);
        assert_eq!(report.indicators_unchanged, 1);
    }

    #[test]
    fn reverse_comparison_swaps_direction_but_preserves_matches() {
        let before = snapshot("A", &[("a", Low), ("b", Medium)], &["x", "z"]);
        let after = snapshot("A", &[("b", High), ("c", Info)], &["y", "z", "w"]);
        let forward = compare(&before, &after).unwrap();
        let reverse = compare(&after, &before).unwrap();
        let swap = |changes: &[Change]| {
            changes
                .iter()
                .map(|c| change(&c.id, c.after, c.before))
                .collect::<Vec<_>>()
        };
        assert_eq!(forward.added, swap(&reverse.not_observed));
        assert_eq!(forward.not_observed, swap(&reverse.added));
        assert_eq!(forward.severity_changed, swap(&reverse.severity_changed));
        assert_eq!(forward.not_comparable, swap(&reverse.not_comparable));
        assert_eq!(forward.unchanged, reverse.unchanged);
        assert_eq!(forward.indicators_added, reverse.indicators_not_observed);
        assert_eq!(forward.indicators_not_observed, reverse.indicators_added);
        assert_eq!(forward.indicators_unchanged, reverse.indicators_unchanged);
    }

    #[test]
    fn empty_identical_and_different_cases() {
        let empty = snapshot("A", &[], &[]);
        let populated = snapshot("A", &[("a", Low), ("b", Medium)], &["x"]);
        for (report, matches, matches_ioc) in [
            (compare(&empty, &empty).unwrap(), 0, 0),
            (compare(&populated, &populated).unwrap(), 2, 1),
        ] {
            assert!(report.added.is_empty());
            assert!(report.not_observed.is_empty());
            assert!(report.severity_changed.is_empty());
            assert_eq!(report.unchanged, matches);
            assert_eq!(report.indicators_added, 0);
            assert_eq!(report.indicators_not_observed, 0);
            assert_eq!(report.indicators_unchanged, matches_ioc);
        }

        assert_eq!(compare(&empty, &populated).unwrap().added.len(), 2);
        assert_eq!(compare(&populated, &empty).unwrap().not_observed.len(), 2);
        let other = snapshot("a", &[], &[]);
        assert_eq!(compare(&empty, &other), Err("snapshot case IDs differ"));
        let bad_case = snapshot("a/b", &[], &[]);
        assert!(compare(&bad_case, &bad_case).is_err());
    }

    #[test]
    fn serialized_comparison_does_not_disclose_indicators_or_make_causal_claims() {
        let before = snapshot("A", &[("finding-1", High)], &["example.invalid"]);
        let after = snapshot("A", &[], &["test.invalid"]);
        let report = compare(&before, &after).unwrap();
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("example.invalid"));
        assert!(!json.contains("test.invalid"));
        let debug = format!("{report:?}");
        assert!(!debug.contains("example.invalid"));
        assert!(!debug.contains("test.invalid"));
        for prohibited in ["fixed", "remediated", "score", "exploit", "detail", "title"] {
            assert!(!json.contains(prohibited));
        }
        assert!(json.contains("\"not_observed\""));
    }

    #[test]
    fn compares_imported_reports_without_copying_display_text_or_iocs() {
        let before = crate::snapshot::parse(
            r#"{"schema":1,"case_id":"A","findings":[{"id":"doc.csp","severity":"high","title":"PRIVATE-TITLE","detail":"PRIVATE-DETAIL"}],"indicators":["domain:example.invalid"]}"#,
        )
        .unwrap();
        let after = crate::snapshot::parse(
            r#"{"schema":1,"case_id":"A","findings":[{"id":"doc.csp","severity":"low","title":"different title","detail":"different detail"}],"indicators":["domain:test.invalid"]}"#,
        )
        .unwrap();
        let result = compare(&before, &after).unwrap();
        assert_eq!(
            result.severity_changed,
            [change("doc.csp", Some(High), Some(Low))]
        );
        assert_eq!(
            (result.indicators_added, result.indicators_not_observed),
            (1, 1)
        );
        let json = serde_json::to_string(&result).unwrap();
        for excluded in ["PRIVATE", "different", "example.invalid", "test.invalid"] {
            assert!(!json.contains(excluded));
        }
    }

    #[test]
    fn redacted_projection_suppresses_only_uncollected_document_and_cookie_claims() {
        let full = snapshot(
            "A",
            &[
                ("doc.csp", Low),
                ("doc.framing", Low),
                ("doc.referrer-default", Info),
                ("cookie.secure", Medium),
                ("cookie.httponly", Medium),
                ("cookie.samesite", Low),
                ("cookie.none-insecure", Medium),
                (COOKIE_UNPARSED, Info),
                ("hsts.absent", Info),
                ("mime.nosniff", Low),
                ("browser.example", Info),
            ],
            &["domain:example.invalid"],
        );
        let projected = snapshot("A", &[(REDACTED, Info)], &["domain:other.invalid"]);
        let forward = compare(&full, &projected).unwrap();
        assert_eq!(forward.added, [change(REDACTED, None, Some(Info))]);
        assert_eq!(
            forward.not_comparable,
            [
                change("cookie.httponly", Some(Medium), None),
                change("cookie.none-insecure", Some(Medium), None),
                change("cookie.samesite", Some(Low), None),
                change("cookie.secure", Some(Medium), None),
                change("doc.csp", Some(Low), None),
                change("doc.framing", Some(Low), None),
            ]
        );
        assert_eq!(
            forward.not_observed,
            [
                change("browser.example", Some(Info), None),
                change(COOKIE_UNPARSED, Some(Info), None),
                change("doc.referrer-default", Some(Info), None),
                change("hsts.absent", Some(Info), None),
                change("mime.nosniff", Some(Low), None),
            ]
        );
        let reverse = compare(&projected, &full).unwrap();
        let swap = |changes: &[Change]| {
            changes
                .iter()
                .map(|c| change(&c.id, c.after, c.before))
                .collect::<Vec<_>>()
        };
        assert_eq!(reverse.not_comparable, swap(&forward.not_comparable));
        assert_eq!(reverse.added, swap(&forward.not_observed));
        assert_eq!(reverse.not_observed, swap(&forward.added));
        assert_eq!(forward.indicators_added, 1);
        assert_eq!(forward.indicators_not_observed, 1);
        let serialized = serde_json::to_value(&forward).unwrap();
        assert_eq!(serialized["not_comparable"].as_array().unwrap().len(), 6);
        assert!(!serialized.to_string().contains("example.invalid"));
    }

    #[test]
    fn limited_projection_masks_all_normal_header_rules_but_not_coverage_markers() {
        let full = snapshot(
            "A",
            &[
                ("hsts.age", Low),
                ("hsts.absent", Info),
                ("hsts.multiple", Low),
                ("mime.nosniff", Low),
                ("doc.csp", Low),
                ("doc.framing", Low),
                ("doc.referrer-default", Info),
                ("doc.referrer-wide", Low),
                ("cookie.secure", Medium),
                (COOKIE_UNPARSED, Info),
                (TYPE_UNKNOWN, Info),
                ("advisory.exact-match", High),
            ],
            &[],
        );
        let limited = snapshot("A", &[(LIMITED, Info), (REDACTED, Info)], &[]);
        let forward = compare(&full, &limited).unwrap();
        let backwards = compare(&limited, &full).unwrap();
        assert_eq!(forward.not_comparable.len(), 9);
        let ids = |changes: &[Change]| changes.iter().map(|c| c.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&forward.not_comparable), ids(&backwards.not_comparable));
        assert!(
            forward
                .not_comparable
                .iter()
                .all(|c| c.before.is_some() && c.after.is_none())
        );
        assert!(
            backwards
                .not_comparable
                .iter()
                .all(|c| c.before.is_none() && c.after.is_some())
        );
        assert_eq!(
            ids(&forward.not_observed),
            ["advisory.exact-match", COOKIE_UNPARSED, TYPE_UNKNOWN]
        );
        assert_eq!(ids(&backwards.added), ids(&forward.not_observed));
        assert_eq!(ids(&forward.added), [LIMITED, REDACTED]);
        assert_eq!(ids(&backwards.not_observed), [LIMITED, REDACTED]);
    }

    #[test]
    fn partial_document_and_cookie_coverage_are_independent() {
        let complete = snapshot(
            "A",
            &[
                ("cookie.httponly", Medium),
                ("cookie.secure", Medium),
                ("doc.csp", Low),
                ("doc.framing", Low),
                ("doc.referrer-default", Info),
                ("doc.referrer-wide", Low),
                ("hsts.age", Low),
                ("mime.nosniff", Low),
            ],
            &[],
        );
        for (marker, expected_masked, expected_remaining) in
            [(TYPE_UNKNOWN, 4, 4), (COOKIE_UNPARSED, 2, 6)]
        {
            let partial = snapshot("A", &[(marker, Info)], &[]);
            let forward = compare(&complete, &partial).unwrap();
            let reverse = compare(&partial, &complete).unwrap();
            assert_eq!(forward.not_comparable.len(), expected_masked);
            assert_eq!(reverse.not_comparable.len(), expected_masked);
            assert_eq!(forward.not_observed.len(), expected_remaining);
            assert_eq!(reverse.added.len(), expected_remaining);
            assert_eq!(forward.added, [change(marker, None, Some(Info))]);
            assert_eq!(reverse.not_observed, [change(marker, Some(Info), None)]);
            for c in forward.not_comparable {
                match marker {
                    TYPE_UNKNOWN => assert!(c.id.starts_with("doc.")),
                    COOKIE_UNPARSED => assert!(c.id.starts_with("cookie.")),
                    _ => unreachable!(),
                }
            }
        }
        let both = snapshot("A", &[(TYPE_UNKNOWN, Info), (COOKIE_UNPARSED, Info)], &[]);
        let result = compare(&complete, &both).unwrap();
        assert_eq!(result.not_comparable.len(), 6);
        assert_eq!(result.not_observed.len(), 2);
    }

    #[test]
    fn mixed_direction_incomparable_changes_are_sorted_and_use_opposite_side_coverage() {
        let before = snapshot(
            "A",
            &[
                (TYPE_UNKNOWN, Info),
                ("cookie.secure", Medium),
                ("hsts.age", Low),
            ],
            &[],
        );
        let after = snapshot(
            "A",
            &[
                (COOKIE_UNPARSED, Info),
                ("doc.csp", Low),
                ("doc.framing", Low),
                ("mime.nosniff", Low),
            ],
            &[],
        );
        let forward = compare(&before, &after).unwrap();
        assert_eq!(
            forward.not_comparable,
            [
                change("cookie.secure", Some(Medium), None),
                change("doc.csp", None, Some(Low)),
                change("doc.framing", None, Some(Low)),
            ]
        );
        assert_eq!(
            forward.added,
            [
                change(COOKIE_UNPARSED, None, Some(Info)),
                change("mime.nosniff", None, Some(Low)),
            ]
        );
        assert_eq!(
            forward.not_observed,
            [
                change(TYPE_UNKNOWN, Some(Info), None),
                change("hsts.age", Some(Low), None),
            ]
        );
        let reverse = compare(&after, &before).unwrap();
        assert_eq!(
            reverse.not_comparable,
            [
                change("cookie.secure", None, Some(Medium)),
                change("doc.csp", Some(Low), None),
                change("doc.framing", Some(Low), None),
            ]
        );
    }

    #[test]
    fn coverage_markers_do_not_reclassify_two_sided_observations() {
        let before = snapshot(
            "A",
            &[
                ("doc.csp", Low),
                ("cookie.secure", Medium),
                ("hsts.age", Low),
                (TYPE_UNKNOWN, Info),
                (REDACTED, Info),
            ],
            &[],
        );
        let after = snapshot(
            "A",
            &[
                ("doc.csp", High),
                ("cookie.secure", Medium),
                ("hsts.age", Info),
                (TYPE_UNKNOWN, Info),
                (REDACTED, Info),
                (LIMITED, Info),
            ],
            &[],
        );
        let compared = compare(&before, &after).unwrap();
        assert_eq!(compared.unchanged, 3);
        assert_eq!(
            compared.severity_changed,
            [
                change("doc.csp", Some(Low), Some(High)),
                change("hsts.age", Some(Low), Some(Info)),
            ]
        );
        assert_eq!(compared.added, [change(LIMITED, None, Some(Info))]);
        assert!(compared.not_observed.is_empty());
        assert!(compared.not_comparable.is_empty());
    }

    #[test]
    fn no_explicit_coverage_limitation_preserves_legacy_json_bytes() {
        let before = snapshot("A", &[("cookie.secure", Medium)], &[]);
        let after = snapshot("A", &[("doc.csp", Low)], &[]);
        let compared = compare(&before, &after).unwrap();
        assert!(compared.not_comparable.is_empty());
        assert_eq!(
            serde_json::to_string(&compared).unwrap(),
            r#"{"schema":1,"case_id":"A","added":[{"id":"doc.csp","before":null,"after":"low"}],"not_observed":[{"id":"cookie.secure","before":"medium","after":null}],"severity_changed":[],"unchanged":0,"indicators_added":0,"indicators_not_observed":0,"indicators_unchanged":0}"#
        );
    }

    #[test]
    fn all_findings_and_indicators_are_accounted_for() {
        // Exhaustively check short, non-overlapping and overlapping sequences.
        // Expected results are independent direct map lookups, not a merge.
        for b in 0..16 {
            for a in 0..16 {
                let make = |mask: usize| {
                    let entries: Vec<_> = ["d", "b", "c", "a"]
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| mask & (1 << i) != 0)
                        .map(|(_, id)| (*id, Low))
                        .collect();
                    snapshot(
                        "A",
                        &entries,
                        &entries.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
                    )
                };
                let before = make(b);
                let after = make(a);
                let actual = compare(&before, &after).unwrap();
                let added: Vec<_> = after
                    .findings
                    .iter()
                    .filter(|(k, _)| !before.findings.contains_key(*k))
                    .map(|(k, v)| change(k, None, Some(*v)))
                    .collect();
                let not_observed: Vec<_> = before
                    .findings
                    .iter()
                    .filter(|(k, _)| !after.findings.contains_key(*k))
                    .map(|(k, v)| change(k, Some(*v), None))
                    .collect();
                assert_eq!(actual.added, added);
                assert_eq!(actual.not_observed, not_observed);
                assert_eq!(actual.unchanged, (b & a).count_ones() as usize);
                assert!(actual.severity_changed.is_empty());
                assert_eq!(actual.indicators_added, actual.added.len());
                assert_eq!(actual.indicators_not_observed, actual.not_observed.len());
                assert_eq!(actual.indicators_unchanged, actual.unchanged);
            }
        }
    }
}
