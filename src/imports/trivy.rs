//! Aggregate a caller-supplied Trivy schema-v2 JSON report. No scanner,
//! network, targets, package identity, source snippets or secret records.
//!
//! The official report structure and misconfiguration status definitions:
//! https://trivy.dev/docs/latest/guide/configuration/reporting/
//! https://github.com/aquasecurity/trivy/blob/main/pkg/types/report.go
//! https://github.com/aquasecurity/trivy/blob/main/pkg/types/misconfiguration.go
//!
//! Trivy omits empty collections in JSON. Distinguish an explicitly present
//! recognized findings array (even empty) from an absent array. A reported
//! zero means zero counted supplied records, not proved scan coverage or safety.

use super::Summary;
use serde_json::{Map, Value};

const MAX_RESULTS: usize = 4096;
// Combined budget for all inspected package, vulnerability and
// misconfiguration rows, including non-failing misconfiguration checks.
const MAX_ROWS: usize = 100_000;
const MAX_CVES: usize = 20_000;
const MAX_ID_BYTES: usize = 256;
const MAX_SEVERITY_BYTES: usize = 32;

fn array<'a>(
    object: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a [Value]>, &'static str> {
    match object.get(key) {
        None => Ok(None),
        Some(Value::Array(rows)) => Ok(Some(rows)),
        Some(_) => Err("Trivy recognized report field is not an array"),
    }
}

fn charge(total: &mut usize, count: usize) -> Result<(), &'static str> {
    *total = total
        .checked_add(count)
        .filter(|&value| value <= MAX_ROWS)
        .ok_or("Trivy supplied record budget exceeded")?;
    Ok(())
}

fn required_text<'a>(
    object: &'a Map<String, Value>,
    key: &str,
    max_bytes: usize,
) -> Result<&'a str, &'static str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| {
            !s.trim().is_empty() && s.len() <= max_bytes && !s.chars().any(char::is_control)
        })
        .ok_or("Trivy record is missing a bounded required string field")
}

// Exact syntax only, aligned with the local advisory/CVE metadata importer;
// never extract a substring from an advisory description or a non-CVE ID.
fn canonical_cve(id: &str) -> bool {
    let Some((year, serial)) = id.strip_prefix("CVE-").and_then(|s| s.split_once('-')) else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=19).contains(&serial.len())
        && serial.bytes().all(|b| b.is_ascii_digit())
}

fn count_finding(summary: &mut Summary, severity: &str) {
    // No score inference from CVSS, status, title or vendor metadata.
    // Unknown/future severity labels remain unknown rather than being
    // silently promoted or dropped. INFO is counted only if explicitly
    // supplied; Trivy's usual levels are UNKNOWN through CRITICAL.
    let count = match severity {
        "INFO" => &mut summary.info,
        "LOW" => &mut summary.low,
        "MEDIUM" => &mut summary.medium,
        "HIGH" => &mut summary.high,
        "CRITICAL" => &mut summary.critical,
        _ => &mut summary.unknown,
    };
    *count += 1;
    summary.records += 1;
}

fn vulnerabilities(summary: &mut Summary, rows: &[Value]) -> Result<(), &'static str> {
    summary.result_sections += 1;
    for row in rows {
        let row = row
            .as_object()
            .ok_or("Trivy vulnerability record is not an object")?;
        let id = required_text(row, "VulnerabilityID", MAX_ID_BYTES)?;
        let severity = required_text(row, "Severity", MAX_SEVERITY_BYTES)?;
        if canonical_cve(id) {
            summary.cves.insert(id.to_owned());
            if summary.cves.len() > MAX_CVES {
                return Err("Trivy unique CVE budget exceeded");
            }
        }
        count_finding(summary, severity);
    }
    Ok(())
}

fn misconfigurations(summary: &mut Summary, rows: &[Value]) -> Result<(), &'static str> {
    summary.result_sections += 1;
    for row in rows {
        let row = row
            .as_object()
            .ok_or("Trivy misconfiguration record is not an object")?;
        match row.get("Status").and_then(Value::as_str) {
            // With include-non-failures Trivy can supply passing checks and
            // exceptions. Their severity is not a reported failed finding.
            Some("PASS" | "EXCEPTION") => {}
            Some("FAIL") => {
                let severity = required_text(row, "Severity", MAX_SEVERITY_BYTES)?;
                count_finding(summary, severity);
            }
            _ => return Err("Trivy misconfiguration status must be PASS, FAIL or EXCEPTION"),
        }
    }
    Ok(())
}

/// Accept only schema-v2 report objects. This function sees a parsed Value,
/// so the boundary caller must separately enforce input-byte and JSON-parser
/// limits. Traversal below touches only the three explicitly supported arrays;
/// Secrets and every other result/metadata field are ignored in entirety.
pub fn parse(value: &Value) -> Result<Summary, &'static str> {
    let root = value
        .as_object()
        .ok_or("expected a Trivy JSON report object")?;
    if root.get("SchemaVersion").and_then(Value::as_u64) != Some(2) {
        return Err("unsupported Trivy report schema; expected SchemaVersion 2");
    }
    let mut summary = Summary::default();
    let Some(results) = array(root, "Results")? else {
        // Genuine reports can omit Results altogether. The section count
        // remains zero rather than claiming either scanner was exercised.
        return Ok(summary);
    };
    if results.len() > MAX_RESULTS {
        return Err("Trivy results section budget exceeded");
    }
    let mut total_rows = 0usize;
    for result in results {
        let result = result
            .as_object()
            .ok_or("Trivy result entry is not an object")?;
        if let Some(rows) = array(result, "Packages")? {
            charge(&mut total_rows, rows.len())?;
            if !rows.iter().all(Value::is_object) {
                return Err("Trivy package record is not an object");
            }
            // Count explicit package entries, not unique names inferred from
            // vulnerability rows. No package name, path or version is read.
            summary.components += rows.len();
        }
        if let Some(rows) = array(result, "Vulnerabilities")? {
            charge(&mut total_rows, rows.len())?;
            vulnerabilities(&mut summary, rows)?;
        }
        if let Some(rows) = array(result, "Misconfigurations")? {
            charge(&mut total_rows, rows.len())?;
            misconfigurations(&mut summary, rows)?;
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_supplied_counts_and_canonical_cves_without_other_fields() {
        let report = json!({
            "SchemaVersion":2,
            "ArtifactName":"CANARY_TARGET",
            "Metadata":{"Private":"CANARY_SECRET"},
            "Results":[
                {
                    "Target":"CANARY_PATH",
                    "Packages":[{"Name":"CANARY_PACKAGE"},{"Name":"CANARY_PACKAGE"}],
                    "Vulnerabilities":[
                        {"VulnerabilityID":"CVE-2026-1234","Severity":"HIGH","PkgName":"CANARY_PACKAGE"},
                        {"VulnerabilityID":"CVE-2026-1234","Severity":"LOW"},
                        {"VulnerabilityID":"GHSA-AAAA-BBBB-CCCC","Severity":"CRITICAL"},
                        {"VulnerabilityID":"CVE-2026-123456789","Severity":"UNKNOWN"},
                        {"VulnerabilityID":"cve-2026-1234","Severity":"INFO"},
                        {"VulnerabilityID":"other CVE-2026-1234","Severity":"MEDIUM"},
                        {"VulnerabilityID":"CVE-2026-123","Severity":"new-category"},
                        {"VulnerabilityID":"CVE-2026-1234-extra","Severity":"high"}
                    ],
                    "Misconfigurations":[
                        {"Status":"FAIL","Severity":"MEDIUM","Title":"CANARY_SECRET"},
                        {"Status":"PASS","Severity":"CRITICAL"},
                        {"Status":"EXCEPTION","Severity":"HIGH"}
                    ],
                    "Secrets":{"arbitrary":["CANARY_SECRET",{"Severity":"CRITICAL"}]},
                    "Licenses":[{"Severity":"CRITICAL"}]
                },
                {
                    "Vulnerabilities":[{"VulnerabilityID":"CVE-2026-4321","Severity":"HIGH"}],
                    "Misconfigurations":[]
                }
            ]
        });
        let result = parse(&report).unwrap();
        assert_eq!(result.records, 10);
        assert_eq!(result.result_sections, 4);
        assert_eq!(result.components, 2);
        assert_eq!(
            (
                result.info,
                result.low,
                result.medium,
                result.high,
                result.critical,
                result.unknown
            ),
            (1, 1, 2, 2, 1, 3)
        );
        assert_eq!(
            result.cves.iter().map(String::as_str).collect::<Vec<_>>(),
            ["CVE-2026-1234", "CVE-2026-123456789", "CVE-2026-4321"]
        );
    }

    #[test]
    fn omission_is_not_explicit_empty_evidence_and_pass_is_not_a_finding() {
        for report in [
            json!({"SchemaVersion":2}),
            json!({"SchemaVersion":2,"Results":[]}),
            json!({"SchemaVersion":2,"Results":[{"Secrets":[{"Severity":"HIGH","Match":"CANARY"}]}]}),
        ] {
            let result = parse(&report).unwrap();
            assert_eq!(result.records, 0);
            assert_eq!(result.result_sections, 0);
            assert_eq!(result.components, 0);
        }
        let result = parse(&json!({"SchemaVersion":2,"Results":[
            {"Vulnerabilities":[]},
            {"Misconfigurations":[{"Status":"PASS"},{"Status":"EXCEPTION"}]}
        ]}))
        .unwrap();
        assert_eq!(result.records, 0);
        assert_eq!(result.result_sections, 2);
    }

    #[test]
    fn malformed_relevant_shapes_and_versions_fail_without_echo() {
        for bad in [
            json!([]),
            json!({}),
            json!({"SchemaVersion":"2"}),
            json!({"SchemaVersion":2.0}),
            json!({"SchemaVersion":3}),
            json!({"SchemaVersion":2,"Results":null}),
            json!({"SchemaVersion":2,"Results":[null]}),
            json!({"SchemaVersion":2,"Results":[{"Packages":[null]}]}),
            json!({"SchemaVersion":2,"Results":[{"Vulnerabilities":"CANARY"}]}),
            json!({"SchemaVersion":2,"Results":[{"Vulnerabilities":[{}]}]}),
            json!({"SchemaVersion":2,"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1234","Severity":7}]}]}),
            json!({"SchemaVersion":2,"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CANARY","Severity":"\nCANARY"}]}]}),
            json!({"SchemaVersion":2,"Results":[{"Misconfigurations":[{"Severity":"HIGH"}]}]}),
            json!({"SchemaVersion":2,"Results":[{"Misconfigurations":[{"Status":"CANARY","Severity":"HIGH"}]}]}),
            json!({"SchemaVersion":2,"Results":[{"Misconfigurations":[{"Status":"FAIL"}]}]}),
        ] {
            let error = parse(&bad).expect_err("malformed report was admitted");
            assert!(!error.contains("CANARY"));
        }
    }

    #[test]
    fn global_caps_fail_closed_instead_of_truncating() {
        let mut charged = MAX_ROWS - 1;
        assert!(charge(&mut charged, 1).is_ok());
        assert_eq!(charged, MAX_ROWS);
        assert!(charge(&mut charged, 1).is_err());
        let mut overflow = MAX_ROWS;
        assert!(charge(&mut overflow, usize::MAX).is_err());
        let result = parse(&json!({"SchemaVersion":2,"Results":vec![json!({});MAX_RESULTS+1]}));
        assert!(result.is_err());
        let result = parse(
            &json!({"SchemaVersion":2,"Results":[{"Vulnerabilities":vec![Value::Null;MAX_ROWS+1]}]}),
        );
        assert!(result.is_err());
        assert!(canonical_cve("CVE-2026-1234"));
        assert!(canonical_cve("CVE-2026-1234567890123456789"));
        assert!(!canonical_cve("CVE-2026-12345678901234567890"));
        assert!(!canonical_cve("prefix-CVE-2026-1234"));
        assert!(!canonical_cve("CVE-2026-１２３４"));
    }
}
