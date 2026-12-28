//! Offline evidence consolidation for explicitly supplied response captures.
//! No request dispatch, target discovery, source-code access or exploitability
//! assessment. Capture labels are operator claims, never network identities.

use crate::{Finding, headers, scope};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_CAPTURES: usize = 32;
pub const MAX_CAPTURE_BYTES: usize = 64 * 1024;

pub struct Input<'a> {
    pub id: &'a str,
    pub headers: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    ReviewedCapture,
    LimitedEvidence,
    NotSupplied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusSource {
    RawStatusLine,
    ProjectionClaim,
    LimitedProjection,
    NotRecorded,
    NotSupplied,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Capture {
    pub id: String,
    pub status: Status,
    pub http_status: Option<u16>,
    pub http_status_source: StatusSource,
    pub findings: Vec<Finding>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Group {
    pub id: &'static str,
    pub captures: Vec<String>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: u32,
    pub case_id: String,
    pub reviewed_captures: usize,
    pub limited_captures: usize,
    pub missing_captures: usize,
    pub captures: Vec<Capture>,
    pub observations: Vec<Group>,
    pub limitations: &'static str,
}

fn coverage_marker(id: &str) -> bool {
    id.starts_with("header.projection-") || matches!(id, "doc.type-unknown" | "cookie.unparsed")
}

// Only call after headers::analyze has accepted the capture. The existing
// header review defaults to 200 for status-less blocks for its own purposes;
// that default must not be exported as a recorded HTTP response code.
fn explicit_status(text: &str) -> Option<u16> {
    let (line, _) = text.split_once('\n')?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    if !line.starts_with("HTTP/") {
        return None;
    }
    line.split(' ').nth(1)?.parse().ok()
}

fn status_evidence(text: &str) -> Result<(Option<u16>, StatusSource), &'static str> {
    if text.trim_start().starts_with('{') {
        let projection = crate::header_projection::parse(text)?;
        if projection.edited || projection.limited {
            return Ok((None, StatusSource::LimitedProjection));
        }
        // The projection's synthetic status line represents a producer claim,
        // not an independently observed protocol exchange.
        return Ok((
            explicit_status(&projection.header_text),
            StatusSource::ProjectionClaim,
        ));
    }
    match explicit_status(text) {
        Some(status) => Ok((Some(status), StatusSource::RawStatusLine)),
        None => Ok((None, StatusSource::NotRecorded)),
    }
}

/// Count observed rules by distinct capture, never by vulnerability or host.
/// No absent rule is interpreted as protection, even for a reviewed capture.
pub fn analyze(case_id: &str, inputs: &[Input<'_>]) -> Result<Report, &'static str> {
    scope::validate_case_id(case_id)?;
    if inputs.is_empty() || inputs.len() > MAX_CAPTURES {
        return Err("web evidence requires one to 32 capture labels");
    }
    let mut ids = BTreeSet::new();
    for input in inputs {
        scope::validate_case_id(input.id)?;
        if !ids.insert(input.id) {
            return Err("duplicate capture label");
        }
        if let Some(text) = input.headers {
            scope::validate_text(text, MAX_CAPTURE_BYTES)?;
        }
    }
    let mut captures = Vec::with_capacity(inputs.len());
    for input in inputs {
        let (status, findings, http_status, http_status_source) = if let Some(text) = input.headers
        {
            let mut findings = headers::analyze(text)?;
            findings.sort_by_key(|finding| finding.id);
            let status = if findings.iter().any(|finding| coverage_marker(finding.id)) {
                Status::LimitedEvidence
            } else {
                Status::ReviewedCapture
            };
            let (http_status, source) = status_evidence(text)?;
            (status, findings, http_status, source)
        } else {
            (
                Status::NotSupplied,
                Vec::new(),
                None,
                StatusSource::NotSupplied,
            )
        };
        captures.push(Capture {
            id: input.id.to_owned(),
            status,
            http_status,
            http_status_source,
            findings,
        });
    }
    captures.sort_by(|a, b| a.id.cmp(&b.id));
    let mut groups: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut reviewed_captures = 0;
    let mut limited_captures = 0;
    let mut missing_captures = 0;
    for capture in &captures {
        match capture.status {
            Status::ReviewedCapture => reviewed_captures += 1,
            Status::LimitedEvidence => limited_captures += 1,
            Status::NotSupplied => missing_captures += 1,
        }
        for finding in &capture.findings {
            if !coverage_marker(finding.id) {
                let labels = groups.entry(finding.id).or_default();
                if labels.last() != Some(&capture.id) {
                    labels.push(capture.id.clone());
                }
            }
        }
    }
    Ok(Report {
        schema: 2,
        case_id: case_id.to_owned(),
        reviewed_captures,
        limited_captures,
        missing_captures,
        captures,
        observations: groups
            .into_iter()
            .map(|(id, captures)| Group { id, captures })
            .collect(),
        limitations: "Operator-supplied response captures only. No target identity, authorization, coverage of the application, actual exploitability or remediation is established. HTTP status is evidence from the supplied artifact, not proof of authorization or enforcement. Empty findings do not establish security.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPTURE: &str =
        "Content-Type: application/json\nSet-Cookie: PRIVATE_NAME=PRIVATE_VALUE\n\n";
    const LIMITED: &str = "Content-Type: unknown\n\n";

    fn input<'a>(id: &'a str, headers: Option<&'a str>) -> Input<'a> {
        Input { id, headers }
    }

    #[test]
    fn grouping_is_deterministic_and_missing_is_never_clean() {
        let inputs = [
            input("B", Some(CAPTURE)),
            input("C", Some(LIMITED)),
            input("A", Some(CAPTURE)),
            input("D", None),
        ];
        let report = analyze("CASE", &inputs).unwrap();
        assert_eq!(
            (
                report.reviewed_captures,
                report.limited_captures,
                report.missing_captures
            ),
            (2, 1, 1)
        );
        assert_eq!(report.captures[3].status, Status::NotSupplied);
        assert_eq!(
            report
                .observations
                .iter()
                .find(|g| g.id == "cookie.secure")
                .unwrap()
                .captures,
            ["A", "B"]
        );
        assert!(
            !report
                .observations
                .iter()
                .any(|g| g.id == "doc.type-unknown")
        );
        assert!(!serde_json::to_string(&report).unwrap().contains("PRIVATE"));
        let reversed = [
            input("D", None),
            input("A", Some(CAPTURE)),
            input("C", Some(LIMITED)),
            input("B", Some(CAPTURE)),
        ];
        assert_eq!(report, analyze("CASE", &reversed).unwrap());
    }

    #[test]
    fn response_status_never_uses_an_inferred_default() {
        let raw = "HTTP/1.1 403 PRIVATE-REASON\r\nContent-Type: application/json\r\n\r\n";
        let report = analyze(
            "CASE",
            &[
                input("A", Some(raw)),
                input("B", Some(CAPTURE)),
                input("C", None),
            ],
        )
        .unwrap();
        let a = &report.captures[0];
        let b = &report.captures[1];
        let c = &report.captures[2];
        assert_eq!(
            (a.http_status, a.http_status_source),
            (Some(403), StatusSource::RawStatusLine)
        );
        assert_eq!(
            (b.http_status, b.http_status_source),
            (None, StatusSource::NotRecorded)
        );
        assert_eq!(
            (c.http_status, c.http_status_source),
            (None, StatusSource::NotSupplied)
        );
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("PRIVATE-REASON")
        );
    }

    #[test]
    fn projected_status_is_a_claim_and_limited_projection_is_unassessed() {
        let projection = serde_json::json!({"schema":1,"kind":"auditglass-header-projection","status":401,"limited":false,"edited":false,"fields":[]});
        let original = projection.to_string();
        let mut edited = projection;
        edited["edited"] = serde_json::json!(true);
        let edited = edited.to_string();
        let report = analyze(
            "CASE",
            &[input("A", Some(&original)), input("B", Some(&edited))],
        )
        .unwrap();
        assert_eq!(report.captures[0].http_status, Some(401));
        assert_eq!(
            report.captures[0].http_status_source,
            StatusSource::ProjectionClaim
        );
        assert_eq!(report.captures[1].http_status, None);
        assert_eq!(
            report.captures[1].http_status_source,
            StatusSource::LimitedProjection
        );
    }

    #[test]
    fn input_is_bounded_and_invalid_capture_is_not_silently_discarded() {
        assert!(analyze("CASE", &[]).is_err());
        assert!(analyze("CASE", &[input("A", Some("wrong"))]).is_err());
        assert!(analyze("CASE", &[input("A", None), input("A", None)]).is_err());
        assert!(analyze("CASE", &[input("https://example.test/", None)]).is_err());
        let oversized = "x".repeat(MAX_CAPTURE_BYTES + 1);
        assert!(analyze("CASE", &[input("A", Some(&oversized))]).is_err());
        let labels: Vec<_> = (0..=MAX_CAPTURES).map(|i| format!("C{i}")).collect();
        let captures: Vec<_> = labels.iter().map(|id| input(id, None)).collect();
        assert!(analyze("CASE", &captures).is_err());
    }
}
