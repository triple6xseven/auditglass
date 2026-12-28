//! Compare explicitly supplied web-evidence schema 2 reports, offline.
//! A label is an operator claim; no target or request equivalence is inferred.
use crate::{
    catalog, imports, scope,
    web_evidence::{MAX_CAPTURES, Status, StatusSource},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_REPORT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFinding {
    id: String,
    severity: String,
    title: String,
    detail: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCapture {
    id: String,
    status: Status,
    http_status: Option<u16>,
    http_status_source: StatusSource,
    findings: Vec<WireFinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireGroup {
    id: String,
    captures: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireReport {
    schema: u32,
    case_id: String,
    reviewed_captures: usize,
    limited_captures: usize,
    missing_captures: usize,
    captures: Vec<WireCapture>,
    observations: Vec<WireGroup>,
    limitations: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HttpEvidence {
    pub code: Option<u16>,
    pub source: StatusSource,
}

struct Evidence {
    status: Status,
    http: HttpEvidence,
    rules: BTreeMap<String, String>,
}

struct Admitted {
    case_id: String,
    captures: BTreeMap<String, Evidence>,
}

fn coverage_marker(id: &str) -> bool {
    id.starts_with("header.projection-") || matches!(id, "doc.type-unknown" | "cookie.unparsed")
}

fn valid_http(capture: &WireCapture, markers: &BTreeSet<&str>) -> bool {
    let code = capture
        .http_status
        .is_some_and(|code| (200..=599).contains(&code));
    let redacted = markers.contains("header.projection-redacted");
    let limited = markers.contains("header.projection-limited");
    match capture.http_status_source {
        StatusSource::RawStatusLine => code && !redacted && !limited,
        StatusSource::ProjectionClaim => code && redacted && !limited,
        StatusSource::LimitedProjection => capture.http_status.is_none() && redacted && limited,
        StatusSource::NotRecorded => capture.http_status.is_none() && !redacted && !limited,
        StatusSource::NotSupplied => {
            capture.http_status.is_none() && capture.status == Status::NotSupplied
        }
    }
}

fn admit(input: &str) -> Result<Admitted, &'static str> {
    scope::validate_text(input, MAX_REPORT_BYTES)?;
    let value = imports::strict_value(input, MAX_REPORT_BYTES)?;
    if !value["captures"].as_array().is_some_and(|captures| {
        captures.iter().all(|capture| {
            capture
                .as_object()
                .is_some_and(|object| object.contains_key("http_status"))
        })
    }) {
        return Err("missing HTTP status field");
    }
    let raw: WireReport =
        serde_json::from_value(value).map_err(|_| "invalid web evidence report fields")?;
    scope::validate_case_id(&raw.case_id)?;
    if raw.schema != 2
        || raw.captures.is_empty()
        || raw.captures.len() > MAX_CAPTURES
        || raw.limitations.len() > 4096
        || raw.observations.len() > catalog::RULES.len()
    {
        return Err("unsupported or oversized web evidence report");
    }
    let mut captures = BTreeMap::new();
    let mut expected = BTreeMap::<String, BTreeSet<String>>::new();
    let (mut reviewed, mut limited, mut missing) = (0, 0, 0);
    for capture in raw.captures {
        scope::validate_case_id(&capture.id)?;
        if capture.findings.len() > catalog::RULES.len() {
            return Err("too many capture findings");
        }
        let mut rules = BTreeMap::new();
        let mut all = BTreeSet::new();
        let mut markers = BTreeSet::new();
        for finding in &capture.findings {
            if !catalog::lookup(&finding.id).is_some_and(|r| r.source == "response-headers")
                || !matches!(
                    finding.severity.as_str(),
                    "info" | "low" | "medium" | "high"
                )
                || finding.title.len() > 512
                || finding.detail.len() > 4096
                || !all.insert(finding.id.as_str())
            {
                return Err("invalid or duplicate header finding");
            }
            if coverage_marker(&finding.id) {
                markers.insert(finding.id.as_str());
            } else {
                rules.insert(finding.id.clone(), finding.severity.clone());
                expected
                    .entry(finding.id.clone())
                    .or_default()
                    .insert(capture.id.clone());
            }
        }
        if !valid_http(&capture, &markers)
            || (capture.http_status_source == StatusSource::LimitedProjection
                && (markers.len() != 2 || !rules.is_empty()))
            || (capture.http_status_source == StatusSource::ProjectionClaim
                && rules.keys().any(|id| {
                    id.starts_with("cookie.") || matches!(id.as_str(), "doc.csp" | "doc.framing")
                }))
        {
            return Err("inconsistent HTTP status provenance");
        }
        match capture.status {
            Status::ReviewedCapture
                if markers.is_empty()
                    && capture.http_status_source != StatusSource::NotSupplied =>
            {
                reviewed += 1
            }
            Status::LimitedEvidence
                if !markers.is_empty()
                    && capture.http_status_source != StatusSource::NotSupplied =>
            {
                limited += 1
            }
            Status::NotSupplied
                if capture.findings.is_empty()
                    && capture.http_status_source == StatusSource::NotSupplied =>
            {
                missing += 1
            }
            _ => return Err("inconsistent capture coverage"),
        }
        if captures
            .insert(
                capture.id,
                Evidence {
                    status: capture.status,
                    http: HttpEvidence {
                        code: capture.http_status,
                        source: capture.http_status_source,
                    },
                    rules,
                },
            )
            .is_some()
        {
            return Err("duplicate capture label");
        }
    }
    if (reviewed, limited, missing)
        != (
            raw.reviewed_captures,
            raw.limited_captures,
            raw.missing_captures,
        )
    {
        return Err("inconsistent capture counts");
    }
    let mut supplied = BTreeMap::new();
    for group in raw.observations {
        let labels: BTreeSet<_> = group.captures.iter().cloned().collect();
        if labels.len() != group.captures.len() || supplied.insert(group.id, labels).is_some() {
            return Err("duplicate observation group or label");
        }
    }
    if expected != supplied {
        return Err("observation groups contradict captures");
    }
    Ok(Admitted {
        case_id: raw.case_id,
        captures,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    BeforeOnly,
    AfterOnly,
    SameObservation,
    SeverityChanged,
    Incomparable,
}

#[derive(Serialize)]
pub struct RuleChange {
    pub id: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub kind: ChangeKind,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpComparison {
    SameCode,
    CodeChanged,
    Incomparable,
}

#[derive(Serialize)]
pub struct CaptureChange {
    pub id: String,
    pub before_coverage: Option<Status>,
    pub after_coverage: Option<Status>,
    pub before_http: Option<HttpEvidence>,
    pub after_http: Option<HttpEvidence>,
    pub http_comparison: HttpComparison,
    pub observations: Vec<RuleChange>,
}

#[derive(Serialize)]
pub struct Comparison {
    pub schema: u32,
    pub case_id: String,
    pub captures: Vec<CaptureChange>,
    pub limitations: &'static str,
}

pub fn compare(before: &str, after: &str) -> Result<Comparison, &'static str> {
    let before = admit(before)?;
    let after = admit(after)?;
    if before.case_id != after.case_id {
        return Err("web evidence case IDs differ");
    }
    let ids: BTreeSet<_> = before
        .captures
        .keys()
        .chain(after.captures.keys())
        .collect();
    let mut captures = Vec::with_capacity(ids.len());
    for id in ids {
        let a = before.captures.get(id);
        let b = after.captures.get(id);
        let before_http = a.map(|c| c.http);
        let after_http = b.map(|c| c.http);
        let http_comparison = match (before_http, after_http) {
            (Some(x), Some(y)) if x.source == y.source && x.code.is_some() && y.code.is_some() => {
                if x.code == y.code {
                    HttpComparison::SameCode
                } else {
                    HttpComparison::CodeChanged
                }
            }
            _ => HttpComparison::Incomparable,
        };
        let coverage = |value: Option<&Evidence>| value.map(|c| c.status);
        let reviewed_pair = coverage(a) == Some(Status::ReviewedCapture)
            && coverage(b) == Some(Status::ReviewedCapture);
        let rule_ids: BTreeSet<_> = a
            .into_iter()
            .flat_map(|c| c.rules.keys())
            .chain(b.into_iter().flat_map(|c| c.rules.keys()))
            .collect();
        let mut observations = Vec::new();
        for rule in rule_ids {
            let x = a.and_then(|c| c.rules.get(rule));
            let y = b.and_then(|c| c.rules.get(rule));
            let kind = match (x, y) {
                (Some(x), Some(y)) if x == y => ChangeKind::SameObservation,
                (Some(_), Some(_)) => ChangeKind::SeverityChanged,
                (Some(_), None) if reviewed_pair => ChangeKind::BeforeOnly,
                (None, Some(_)) if reviewed_pair => ChangeKind::AfterOnly,
                _ => ChangeKind::Incomparable,
            };
            observations.push(RuleChange {
                id: rule.clone(),
                before: x.cloned(),
                after: y.cloned(),
                kind,
            });
        }
        captures.push(CaptureChange {
            id: id.clone(),
            before_coverage: coverage(a),
            after_coverage: coverage(b),
            before_http,
            after_http,
            http_comparison,
            observations,
        });
    }
    Ok(Comparison {
        schema: 1,
        case_id: before.case_id,
        captures,
        limitations: "Differences in supplied observations only. Same label or HTTP status does not establish request or target equivalence. Before-only and after-only do not establish remediation, regression or exploitability.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web_evidence::{self, Input};
    use serde_json::{Value, json};

    fn report(inputs: &[(&str, Option<&str>)]) -> String {
        let captures: Vec<_> = inputs
            .iter()
            .map(|(id, headers)| Input {
                id,
                headers: *headers,
            })
            .collect();
        serde_json::to_string(&web_evidence::analyze("CASE", &captures).unwrap()).unwrap()
    }

    fn compare_json(before: &str, after: &str) -> Value {
        serde_json::to_value(compare(before, after).unwrap()).unwrap()
    }

    const HTML: &str = "HTTP/1.1 200\nContent-Type: text/html\n\n";
    const JSON: &str = "HTTP/1.1 200\nContent-Type: application/json\n\n";
    const LIMITED: &str = "HTTP/1.1 200\nContent-Type: unknown\n\n";

    #[test]
    fn same_total_moving_between_labels_is_not_unchanged() {
        let a = report(&[("A", Some(HTML)), ("B", Some(JSON))]);
        let b = report(&[("B", Some(HTML)), ("A", Some(JSON))]);
        let diff = compare_json(&a, &b);
        let a_rules = diff["captures"][0]["observations"].as_array().unwrap();
        let b_rules = diff["captures"][1]["observations"].as_array().unwrap();
        assert_eq!(
            a_rules.iter().find(|r| r["id"] == "doc.csp").unwrap()["kind"],
            "before_only"
        );
        assert_eq!(
            b_rules.iter().find(|r| r["id"] == "doc.csp").unwrap()["kind"],
            "after_only"
        );
    }

    #[test]
    fn missing_limited_and_absent_are_not_remediation() {
        let a = report(&[("A", Some(HTML)), ("B", Some(HTML)), ("C", Some(HTML))]);
        let b = report(&[("A", None), ("B", Some(LIMITED))]);
        let diff = compare_json(&a, &b);
        for capture in diff["captures"].as_array().unwrap() {
            let rule = capture["observations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == "doc.csp")
                .unwrap();
            assert_eq!(rule["kind"], "incomparable");
        }
        assert_eq!(diff["captures"][0]["after_coverage"], "not_supplied");
        assert_eq!(diff["captures"][1]["after_coverage"], "limited_evidence");
        assert!(diff["captures"][2]["after_coverage"].is_null());
    }

    #[test]
    fn raw_and_projected_status_are_not_equivalent() {
        let raw = "HTTP/1.1 403\nContent-Type: application/json\n\n";
        let projection = json!({"schema":1,"kind":"auditglass-header-projection","status":403,"limited":false,"edited":false,"fields":[]}).to_string();
        let a = report(&[("A", Some(raw)), ("B", Some(raw)), ("C", Some(raw))]);
        let b = report(&[
            ("A", Some(JSON)),
            ("B", Some(&projection)),
            ("C", Some("Content-Type: application/json\n\n")),
        ]);
        let diff = compare_json(&a, &b);
        assert_eq!(diff["captures"][0]["http_comparison"], "code_changed");
        assert_eq!(diff["captures"][1]["http_comparison"], "incomparable");
        assert_eq!(diff["captures"][2]["http_comparison"], "incomparable");
    }

    #[test]
    fn malformed_counts_groups_and_provenance_fail_without_leaking_details() {
        let valid = report(&[("A", Some(HTML))]);
        let mut malformed: Value = serde_json::from_str(&valid).unwrap();
        malformed["reviewed_captures"] = json!(2);
        assert!(compare(&valid, &malformed.to_string()).is_err());
        let mut malformed: Value = serde_json::from_str(&valid).unwrap();
        malformed["observations"] = json!([]);
        assert!(compare(&valid, &malformed.to_string()).is_err());
        let mut malformed: Value = serde_json::from_str(&valid).unwrap();
        malformed["captures"][0]["http_status_source"] = json!("not_recorded");
        assert!(compare(&valid, &malformed.to_string()).is_err());
        let mut malformed: Value = serde_json::from_str(&valid).unwrap();
        malformed["captures"][0]["findings"][0]["detail"] = json!("PRIVATE-TEXT");
        assert!(
            !compare_json(&valid, &malformed.to_string())
                .to_string()
                .contains("PRIVATE-TEXT")
        );
        assert!(compare(&valid, &valid.replace("CASE", "OTHER")).is_err());
    }
}
