//! Offline evidence consolidation for explicitly supplied response captures.
//! No request dispatch, target discovery, source-code access or exploitability
//! assessment. Capture labels are operator claims, never network identities.

use crate::{Finding, headers, scope};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_CAPTURES: usize = 32;
pub const MAX_CAPTURE_BYTES: usize = 64 * 1024;

pub struct Input<'a> {
    pub id: &'a str,
    pub headers: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    ReviewedCapture,
    LimitedEvidence,
    NotSupplied,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Capture {
    pub id: String,
    pub status: Status,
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
        let (status, findings) = if let Some(text) = input.headers {
            let mut findings = headers::analyze(text)?;
            findings.sort_by_key(|finding| finding.id);
            let status = if findings.iter().any(|finding| coverage_marker(finding.id)) {
                Status::LimitedEvidence
            } else {
                Status::ReviewedCapture
            };
            (status, findings)
        } else {
            (Status::NotSupplied, Vec::new())
        };
        captures.push(Capture {
            id: input.id.to_owned(),
            status,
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
        schema: 1,
        case_id: case_id.to_owned(),
        reviewed_captures,
        limited_captures,
        missing_captures,
        captures,
        observations: groups
            .into_iter()
            .map(|(id, captures)| Group { id, captures })
            .collect(),
        limitations: "Operator-supplied response captures only. No target identity, authorization, coverage of the application, actual exploitability or remediation is established. Empty findings do not establish security.",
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
