//! Admission and aggregation of explicitly supplied source-review v1 results.
//! No source is read or executed here. Locations and untrusted display text
//! are checked but discarded; only canonical candidate kinds and counts remain.
//! A syntactic candidate is not evidence of exploitability or safety.

use super::{Count, Summary};
use crate::source_review::{Language, MAX_SOURCE_BYTES};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

// Align with the observation cap of the source-review v1 producer. Bound
// external display strings consistently with existing plan snapshot admission.
const MAX_OBSERVATIONS: usize = 4096;
const MAX_DISPLAY_BYTES: usize = 1024;

fn object<'a>(value: &'a Value, keys: &[&str]) -> Result<&'a Map<String, Value>, &'static str> {
    value
        .as_object()
        .filter(|fields| {
            fields.len() == keys.len() && keys.iter().all(|key| fields.contains_key(*key))
        })
        .ok_or("invalid source review object shape")
}

fn language(name: &str) -> Result<Language, &'static str> {
    Language::ALL
        .into_iter()
        .find(|lang| lang.name() == name)
        .ok_or("unsupported source review language")
}

/// Canonical v1 vocabulary. Java/PHP do not currently produce the separate
/// apparent-binding category; a fabricated association is not a valid result
/// of those adapters. These categories describe syntax, not verified risks.
fn kind_info(lang: Language, id: &str) -> Option<(&'static str, &'static str)> {
    match id {
        "dynamic-sql-construction" => Some(("dynamic-sql-construction", "medium")),
        "literal-bound-parameters" if !matches!(lang, Language::Java | Language::Php) => {
            Some(("literal-bound-parameters", "info"))
        }
        "literal-query" => Some(("literal-query", "info")),
        "unresolved-query" => Some(("unresolved-query", "info")),
        _ => None,
    }
}

fn position(value: &Value) -> Result<u64, &'static str> {
    value
        .as_u64()
        .filter(|n| (1..=MAX_SOURCE_BYTES as u64).contains(n))
        .ok_or("invalid source review observation position")
}

pub(super) fn parse(value: &Value) -> Result<Summary, &'static str> {
    let fields = object(
        value,
        &[
            "schema",
            "language",
            "observations",
            "inspected_calls",
            "parse_complete",
        ],
    )?;
    if fields["schema"].as_u64() != Some(1) {
        return Err("unsupported source review schema");
    }
    let lang = language(
        fields["language"]
            .as_str()
            .ok_or("source review language must be text")?,
    )?;
    let observations = fields["observations"]
        .as_array()
        .filter(|rows| rows.len() <= MAX_OBSERVATIONS)
        .ok_or("invalid or excessive source review observations")?;
    let inspected = observations.len();
    if fields["inspected_calls"].as_u64() != Some(inspected as u64) {
        return Err("source review observation count mismatch");
    }
    let parse_complete = fields["parse_complete"]
        .as_bool()
        .ok_or("source review completeness must be boolean")?;

    let mut locations = BTreeSet::new();
    let mut grouped: BTreeMap<(&'static str, &'static str), usize> = BTreeMap::new();
    let mut unknown = 0;
    for observation in observations {
        let row = object(
            observation,
            &["line", "column", "kind", "severity", "summary"],
        )?;
        let line = position(&row["line"])?;
        let column = position(&row["column"])?;
        // Since coordinates are one-based byte offsets into a bounded source,
        // there must be room for at least (line - 1) newlines and column bytes.
        // Traversal order is not guaranteed to be location-sorted (nested calls).
        if line + column > MAX_SOURCE_BYTES as u64 + 1 || !locations.insert((line, column)) {
            return Err("invalid or duplicate source review observation position");
        }
        let (id, severity) = kind_info(
            lang,
            row["kind"]
                .as_str()
                .ok_or("source review candidate kind must be text")?,
        )
        .ok_or("unknown source review candidate kind for language")?;
        if row["severity"].as_str() != Some(severity) {
            return Err("invalid source review candidate severity");
        }
        // Display text is untrusted. Its content is not interpreted or copied.
        row["summary"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= MAX_DISPLAY_BYTES)
            .ok_or("invalid source review display text")?;
        *grouped.entry((id, severity)).or_default() += 1;
        if id == "unresolved-query" {
            unknown += 1;
        }
    }

    let summary = Summary {
        format: lang.name().into(),
        inspected,
        unknown,
        parse_complete,
        counts: grouped
            .into_iter()
            .map(|((id, severity), count)| Count {
                id: id.into(),
                severity: severity.into(),
                count,
            })
            .collect(),
    };
    validate_summary(&summary)?;
    Ok(summary)
}

/// Validate aggregates independently of their original report. This checks
/// canonical structure and consistency, not report authenticity, the source
/// coordinates themselves, or any unobserved coverage in incomplete reviews.
pub(super) fn validate_summary(summary: &Summary) -> Result<(), &'static str> {
    let lang = language(&summary.format)?;
    if summary.inspected > MAX_OBSERVATIONS
        || summary.unknown > summary.inspected
        || summary.counts.len() > 4
    {
        return Err("source summary count limit exceeded");
    }
    let mut last_id = None;
    let mut total = 0usize;
    let mut unknown = 0;
    for row in &summary.counts {
        let (id, severity) =
            kind_info(lang, &row.id).ok_or("unknown source summary candidate kind for language")?;
        if last_id.is_some_and(|prev| prev >= id)
            || row.severity != severity
            || row.count == 0
            || row.count > MAX_OBSERVATIONS
        {
            return Err("invalid or noncanonical source summary count");
        }
        total = total
            .checked_add(row.count)
            .filter(|n| *n <= MAX_OBSERVATIONS)
            .ok_or("source summary count limit exceeded")?;
        if id == "unresolved-query" {
            unknown = row.count;
        }
        last_id = Some(id);
    }
    if total != summary.inspected || unknown != summary.unknown {
        return Err("source summary counts are inconsistent");
    }
    // Incomplete stays incomplete. An externally supplied partial review may
    // contain valid candidate counts, but cannot establish full coverage.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(line: usize, column: usize, kind: &str, severity: &str) -> Value {
        json!({
            "line": line,
            "column": column,
            "kind": kind,
            "severity": severity,
            "summary": "synthetic private display text is discarded"
        })
    }

    fn report(lang: &str, observations: Vec<Value>, complete: bool) -> Value {
        json!({
            "schema":1,
            "language":lang,
            "inspected_calls":observations.len(),
            "parse_complete":complete,
            "observations":observations
        })
    }

    #[test]
    fn actual_v1_reports_from_all_six_producers_are_admitted() {
        let cases = [
            (Language::Python, "cursor.execute('SELECT 1')\n"),
            (Language::JavaScript, "db.query('SELECT 1');"),
            (Language::TypeScript, "db.query<Row>('SELECT 1');"),
            (
                Language::Tsx,
                "const x = <div>{db.query('SELECT 1')}</div>;",
            ),
            (
                Language::Java,
                "class Demo { void m() { stmt.executeQuery(\"SELECT 1\"); } }",
            ),
            (Language::Php, "<?php $db->query('SELECT 1');"),
        ];
        for (lang, source) in cases {
            let observed = crate::source_review::review(lang, source).unwrap();
            let summary = parse(&serde_json::to_value(observed).unwrap()).unwrap();
            assert_eq!(summary.format, lang.name());
            assert_eq!(
                (summary.inspected, summary.unknown, summary.parse_complete),
                (1, 0, true)
            );
            assert_eq!(
                summary.counts,
                vec![Count {
                    id: "literal-query".into(),
                    severity: "info".into(),
                    count: 1
                }]
            );
        }
    }

    #[test]
    fn canonical_counts_are_order_independent_and_discard_display_and_locations() {
        let mut rows = vec![
            row(10, 4, "unresolved-query", "info"),
            row(2, 8, "dynamic-sql-construction", "medium"),
            row(9, 2, "literal-query", "info"),
            row(8, 1, "unresolved-query", "info"),
            row(3, 5, "literal-bound-parameters", "info"),
        ];
        let first = parse(&report("typescript", rows.clone(), false)).unwrap();
        rows.reverse();
        assert_eq!(first, parse(&report("typescript", rows, false)).unwrap());
        assert_eq!(
            (first.inspected, first.unknown, first.parse_complete),
            (5, 2, false)
        );
        let value = serde_json::to_value(&first).unwrap();
        assert_eq!(
            value["counts"],
            json!([
                {"id":"dynamic-sql-construction","severity":"medium","count":1},
                {"id":"literal-bound-parameters","severity":"info","count":1},
                {"id":"literal-query","severity":"info","count":1},
                {"id":"unresolved-query","severity":"info","count":2}
            ])
        );
        let output = value.to_string();
        assert!(!output.contains("private"));
        assert!(!output.contains("\"line\""));
        assert!(!output.contains("\"column\""));
        assert!(!parse(&report("php", vec![], false)).unwrap().parse_complete);
    }

    #[test]
    fn exact_shape_and_integer_boolean_types_are_required() {
        let base = report("javascript", vec![row(1, 1, "literal-query", "info")], true);
        for (key, value) in [
            ("schema", json!(2)),
            ("schema", json!(1.0)),
            ("language", json!("js")),
            ("language", json!(null)),
            ("inspected_calls", json!(0)),
            ("inspected_calls", json!(1.0)),
            ("parse_complete", json!("true")),
            ("observations", json!({})),
        ] {
            let mut bad = base.clone();
            bad[key] = value;
            assert!(parse(&bad).is_err());
        }
        let mut legacy = base.clone();
        legacy.as_object_mut().unwrap().remove("language");
        assert!(parse(&legacy).is_err());
        let mut extra = base.clone();
        extra["source"] = json!("forbidden payload");
        assert!(parse(&extra).is_err());
        let mut nested = base;
        nested["observations"][0]["raw"] = json!("forbidden payload");
        assert!(parse(&nested).is_err());
    }

    #[test]
    fn malformed_positions_vocabulary_and_display_text_fail_closed() {
        let base = row(1, 1, "literal-query", "info");
        for (key, value) in [
            ("line", json!(0)),
            ("column", json!(-1)),
            ("line", json!(1.0)),
            ("column", json!(MAX_SOURCE_BYTES + 1)),
            ("kind", json!("private-kind")),
            ("severity", json!("high")),
            ("summary", json!(null)),
            ("summary", json!("")),
            ("summary", json!("x".repeat(MAX_DISPLAY_BYTES + 1))),
        ] {
            let mut bad = base.clone();
            bad[key] = value;
            assert!(parse(&report("javascript", vec![bad], true)).is_err());
        }
        assert!(
            parse(&report(
                "javascript",
                vec![row(MAX_SOURCE_BYTES, 2, "literal-query", "info")],
                true
            ))
            .is_err()
        );
        assert!(parse(&report("javascript", vec![base.clone(), base], true)).is_err());
        for lang in ["java", "php"] {
            assert!(
                parse(&report(
                    lang,
                    vec![row(1, 1, "literal-bound-parameters", "info")],
                    true
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn exact_row_cap_and_independent_summary_invariants() {
        let rows: Vec<_> = (1..=MAX_OBSERVATIONS)
            .map(|line| row(line, 1, "unresolved-query", "info"))
            .collect();
        let valid = parse(&report("php", rows.clone(), true)).unwrap();
        assert_eq!(
            (valid.inspected, valid.unknown),
            (MAX_OBSERVATIONS, MAX_OBSERVATIONS)
        );
        let mut too_many = rows;
        too_many.push(row(MAX_OBSERVATIONS + 1, 1, "literal-query", "info"));
        assert!(parse(&report("php", too_many, true)).is_err());
        let mut bad = valid.clone();
        bad.unknown -= 1;
        assert!(validate_summary(&bad).is_err());
        let mut bad = valid.clone();
        bad.counts[0].count = usize::MAX;
        assert!(validate_summary(&bad).is_err());
        let mut bad = valid.clone();
        bad.counts[0].count = 0;
        assert!(validate_summary(&bad).is_err());
        let mut bad = valid.clone();
        bad.counts.push(bad.counts[0].clone());
        assert!(validate_summary(&bad).is_err());
        let mut bad = valid.clone();
        bad.counts.insert(
            0,
            Count {
                id: "unrecognized".into(),
                severity: "info".into(),
                count: 1,
            },
        );
        assert!(validate_summary(&bad).is_err());
        let mut bad = valid;
        bad.format = "Python".into();
        assert!(validate_summary(&bad).is_err());
        let mut ordered = parse(&report(
            "tsx",
            vec![
                row(1, 1, "literal-query", "info"),
                row(2, 1, "dynamic-sql-construction", "medium"),
            ],
            true,
        ))
        .unwrap();
        ordered.counts.reverse();
        assert!(validate_summary(&ordered).is_err());
    }
}
