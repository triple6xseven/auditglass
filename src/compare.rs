//! Deterministic differences between two snapshots of observations.
//!
//! Absence in a later snapshot is not proof of remediation; the later
//! evidence might be incomplete, changed, or taken under different conditions.
//! Findings retain only IDs and severities, and IOC changes are counts only.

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
    pub severity_changed: Vec<Change>,
    pub unchanged: usize,
    pub indicators_added: usize,
    pub indicators_not_observed: usize,
    pub indicators_unchanged: usize,
}

/// Compare observations under the same opaque case label. Each findings
/// category is sorted by ID. There is no assessment of overall risk, exploit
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
        severity_changed: Vec::new(),
        unchanged: 0,
        indicators_added: after.indicators.len() - indicators_unchanged,
        indicators_not_observed: before.indicators.len() - indicators_unchanged,
        indicators_unchanged,
    };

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
                result.not_observed.push(Change {
                    id: pid.clone(),
                    before: Some(*ps),
                    after: None,
                });
                p = previous.next();
            }
            (_, Some((cid, cs))) => {
                result.added.push(Change {
                    id: cid.clone(),
                    before: None,
                    after: Some(*cs),
                });
                c = current.next();
            }
            (Some((pid, ps)), None) => {
                result.not_observed.push(Change {
                    id: pid.clone(),
                    before: Some(*ps),
                    after: None,
                });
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
