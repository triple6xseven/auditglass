//! Offline aggregate projection of SARIF 2.1.0 report metadata.
//!
//! Based on the OASIS standard, sections 3.13 (log), 3.14.23 (results),
//! 3.27.10 (level), and 3.8 (property bags):
//! https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
//!
//! Only inline result objects count; duplicate observations count as distinct
//! supplied records. Missing/null results are not a measured zero-results
//! analysis. Explicit levels map to our aggregate buckets; rule defaults,
//! overrides, ranks, tags and free-text content are not interpreted.
//! This is not a full SARIF schema validator or security verification.
//!
//! SARIF has no standard dedicated CVE result field. We accept only exact
//! canonical IDs explicitly supplied in the custom result property bag:
//! `properties.cve` (string) and `properties.cves` (array of strings).
//! No rule names, raw results, paths, messages, source text or URLs are
//! retained. External references, schemas and linked artifacts are never read.

use super::Summary;
use serde_json::{Map, Value};

const MAX_RUNS: usize = 1024;
const MAX_RESULTS: usize = 100_000;
const MAX_CVE_VALUES_PER_RESULT: usize = 256;
const MAX_CVE_VALUES_TOTAL: usize = 100_000;
const MAX_UNIQUE_CVES: usize = 20_000;

fn canonical_cve(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, serial)) = rest.split_once('-') else {
        return false;
    };
    // Same exact syntactic contract as the local CVE metadata importer.
    // This does not look up the CVE, establish its existence, or verify
    // that it applies to any component.
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=19).contains(&serial.len())
        && serial.bytes().all(|b| b.is_ascii_digit())
}

fn collect_cve(
    value: &Value,
    summary: &mut Summary,
    inspected: &mut usize,
) -> Result<(), &'static str> {
    if *inspected == MAX_CVE_VALUES_TOTAL {
        return Err("SARIF report CVE value limit exceeded");
    }
    *inspected += 1;
    if let Some(id) = value.as_str().filter(|v| canonical_cve(v))
        && !summary.cves.contains(id)
    {
        if summary.cves.len() == MAX_UNIQUE_CVES {
            return Err("SARIF report distinct CVE limit exceeded");
        }
        summary.cves.insert(id.to_owned());
    }
    Ok(())
}

fn collect_explicit_cves(
    result: &Map<String, Value>,
    summary: &mut Summary,
    inspected: &mut usize,
) -> Result<(), &'static str> {
    let Some(properties) = result.get("properties") else {
        return Ok(());
    };
    let properties = properties
        .as_object()
        .ok_or("SARIF result properties must be an object")?;
    // Custom property values may have any JSON type. Unsupported extension
    // shapes and noncanonical values are ignored, never recursively searched.
    let cve = properties.get("cve");
    let values = properties.get("cves").and_then(Value::as_array);
    if values.map_or(0, Vec::len) > MAX_CVE_VALUES_PER_RESULT - usize::from(cve.is_some()) {
        return Err("SARIF result CVE value limit exceeded");
    }
    if let Some(cve) = cve {
        collect_cve(cve, summary, inspected)?;
    }
    if let Some(values) = values {
        for value in values {
            collect_cve(value, summary, inspected)?;
        }
    }
    Ok(())
}

/// Summarize actual result records in an already byte/node-bounded JSON value.
/// A report with explicit empty arrays has zero supplied observations; absent
/// result data has no corresponding result section. Neither is a statement
/// about system safety or analysis coverage. Excess cardinality or malformed
/// traversed structure returns a static error, never a partial summary.
pub fn parse(value: &Value) -> Result<Summary, &'static str> {
    let root = value
        .as_object()
        .ok_or("SARIF report must be a JSON object")?;
    if root.get("version").and_then(Value::as_str) != Some("2.1.0") {
        return Err("SARIF report version must be 2.1.0");
    }
    let runs = match root.get("runs") {
        // SARIF permits null when the producer failed to populate runs.
        // The coverage counter stays zero; do not infer a clean scan.
        Some(Value::Null) => return Ok(Summary::default()),
        Some(Value::Array(runs)) => runs,
        _ => return Err("SARIF report requires a runs array or null"),
    };
    if runs.len() > MAX_RUNS {
        return Err("SARIF report run limit exceeded");
    }
    let mut summary = Summary::default();
    let mut inspected_cves = 0;
    for run in runs {
        let run = run.as_object().ok_or("SARIF run must be an object")?;
        let results = match run.get("results") {
            // Missing/null denotes no supplied result data, as distinct
            // from a successfully provided empty array.
            None | Some(Value::Null) => continue,
            Some(Value::Array(results)) => results,
            _ => return Err("SARIF run results must be an array or null"),
        };
        summary.result_sections += 1;
        if results.len() > MAX_RESULTS - summary.records {
            return Err("SARIF report result limit exceeded");
        }
        for result in results {
            let result = result.as_object().ok_or("SARIF result must be an object")?;
            summary.records += 1;
            // These are source-tool labels, not CVSS scores. Explicit none
            // is the informational bucket (severity not applicable in SARIF).
            // An omitted or unsupported level remains unknown; we deliberately
            // do not infer the standard's rule-level defaults or overrides.
            match result.get("level").and_then(Value::as_str) {
                Some("error") => summary.high += 1,
                Some("warning") => summary.medium += 1,
                Some("note") => summary.low += 1,
                Some("none") => summary.info += 1,
                _ => summary.unknown += 1,
            }
            collect_explicit_cves(result, &mut summary, &mut inspected_cves)?;
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn explicit_result_levels_are_exact_and_duplicate_records_count_once_each() {
        let input = json!({
            "version": "2.1.0",
            "runs": [
                {"tool": {"driver": {"rules":[{"defaultConfiguration":{"level":"error"}}]}},
                 "results": [
                    {"level":"error"}, {"level":"warning"}, {"level":"note"},
                    {"level":"none"}, {"level":"error"}, {"level":"error"},
                    {"ruleIndex":0}, {"level":"critical"}, {"level":"Error"}
                ]},
                {"results": [
                    {"level":null}, {"level":2}, {"level":true},
                    {"kind":"pass"}, {"level":" warning "}
                ]}
            ]
        });
        let summary = parse(&input).unwrap();
        assert_eq!(summary.result_sections, 2);
        assert_eq!(summary.records, 14);
        assert_eq!(
            (
                summary.info,
                summary.low,
                summary.medium,
                summary.high,
                summary.critical,
                summary.unknown
            ),
            (1, 1, 1, 3, 0, 8)
        );
        assert!(summary.cves.is_empty());
        assert_eq!(summary.components, 0);
    }

    #[test]
    fn absent_result_evidence_is_not_an_explicit_empty_section() {
        let absent = [
            json!({"version":"2.1.0","runs":null}),
            json!({"version":"2.1.0","runs":[]}),
            json!({"version":"2.1.0","runs":[{},{"results":null}]}),
        ];
        for value in absent {
            assert_eq!(parse(&value).unwrap(), Summary::default());
        }
        let summary = parse(&json!({
            "version":"2.1.0",
            "runs":[{"results":[]},{},{"results":null},{"results":[]}]
        }))
        .unwrap();
        assert_eq!(summary.records, 0);
        assert_eq!(summary.result_sections, 2);
    }

    #[test]
    fn only_explicit_whole_canonical_cve_values_survive() {
        let input = json!({
            "version":"2.1.0",
            "$schema":"https://example.invalid/PRIVATE-SCHEMA",
            "runs":[
                {"properties":{"cve":"CVE-2025-1000"},
                 "tool":{"driver":{"rules":[{"id":"CVE-2025-2000","properties":{"cve":"CVE-2025-3000"}}]}},
                 "externalPropertyFileReferences":{"results":[{"location":{"uri":"file:///PRIVATE-PATH"}}]},
                 "results":[
                    {"level":"error","ruleId":"CVE-2025-4000",
                     "message":{"text":"PRIVATE-CONTENT CVE-2025-5000"},
                     "locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///PRIVATE-PATH/CVE-2025-6000"}}}],
                     "properties":{
                        "cve":"CVE-2026-1234",
                        "cves":[
                            "CVE-2026-1234","CVE-2026-1234567","cve-2026-4321",
                            " CVE-2026-4321","CVE-2026-4321-suffix","CVE-2026-123",
                            "CVE-2026-1234 CVE-2026-5678","CVE-26-1234",
                            {"id":"CVE-2025-8000"},null
                        ],
                        "tags":["CVE-2025-9000"],
                        "unrecognized":{"cve":"CVE-2025-9001"}
                     }},
                    {"properties":{"cve":["CVE-2025-9002"],"cves":"CVE-2025-9003"}},
                    {"properties":{"cve":"CVE-2026-1234567890123456789"}},
                    {"properties":{"cve":"CVE-2026-12345678901234567890"}}
                 ]}
            ],
            "inlineExternalProperties":[{"results":[{"level":"error","properties":{"cve":"CVE-2025-9004"}}]}]
        });
        let summary = parse(&input).unwrap();
        assert_eq!(summary.records, 4);
        assert_eq!(
            summary.cves.iter().map(String::as_str).collect::<Vec<_>>(),
            [
                "CVE-2026-1234",
                "CVE-2026-1234567",
                "CVE-2026-1234567890123456789"
            ]
        );
        let output = serde_json::to_string(&summary).unwrap();
        assert!(!output.contains("PRIVATE"));
        assert!(!output.contains("CVE-2025"));
        assert!(!output.contains("https://"));
    }

    #[test]
    fn malformed_traversed_structure_returns_static_errors() {
        for input in [
            json!([]),
            json!({"version":"2.0.0","runs":[]}),
            json!({"version":"2.1.0"}),
            json!({"version":"2.1.0","runs":"PRIVATE-RUNS"}),
            json!({"version":"2.1.0","runs":[null]}),
            json!({"version":"2.1.0","runs":[{"results":{}}]}),
            json!({"version":"2.1.0","runs":[{"results":[{"level":"note"},"PRIVATE-RESULT"]}]}),
            json!({"version":"2.1.0","runs":[{"results":[{"properties":"PRIVATE-PROPERTIES"}]}]}),
        ] {
            assert!(!parse(&input).unwrap_err().contains("PRIVATE"));
        }
    }

    #[test]
    fn run_result_and_cve_limits_are_enforced_without_partial_results() {
        let runs = vec![json!({"results":[]}); MAX_RUNS + 1];
        assert!(parse(&json!({"version":"2.1.0","runs":runs})).is_err());
        let results = vec![json!({}); MAX_RESULTS];
        let report = json!({"version":"2.1.0","runs":[{"results":results}]});
        assert_eq!(parse(&report).unwrap().records, MAX_RESULTS);
        let mut oversized = report;
        oversized["runs"]
            .as_array_mut()
            .unwrap()
            .push(json!({"results":[{}]}));
        assert!(parse(&oversized).is_err());
        let oversized = json!({
            "version":"2.1.0",
            "runs":[{"results":[{"properties":{"cves":vec![json!("not-an-id");MAX_CVE_VALUES_PER_RESULT+1]}}]}]
        });
        assert!(parse(&oversized).is_err());

        let mut summary = Summary::default();
        let mut inspected = MAX_CVE_VALUES_TOTAL - 1;
        assert!(collect_cve(&json!(null), &mut summary, &mut inspected).is_ok());
        assert!(collect_cve(&json!(null), &mut summary, &mut inspected).is_err());
        summary.cves = (0..MAX_UNIQUE_CVES)
            .map(|n| format!("CVE-2026-{:05}", 10_000 + n))
            .collect();
        inspected = 0;
        assert!(collect_cve(&json!("CVE-2026-10000"), &mut summary, &mut inspected).is_ok());
        assert!(collect_cve(&json!("CVE-2026-99999"), &mut summary, &mut inspected).is_err());
    }
}
