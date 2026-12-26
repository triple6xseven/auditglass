//! Pure comparison of a predeclared local-lab expectation and one bounded
//! response-header analyzer result. Matching literal diagnostics is neither
//! vulnerability validation nor a safety certification. Transport failures
//! and cancellation have no observed rule/status comparison.

use super::ProbeSpec;
use crate::{Finding, catalog};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeState {
    Matched,
    Mismatched,
    Partial,
    Error,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeResult {
    pub id: String,
    pub state: ProbeState,
    pub status: Option<u16>,
    pub elapsed_ms: Option<u64>,
    pub expected_status: u16,
    pub expected_rules: Vec<String>,
    pub observed_rules: Vec<String>,
    pub missing_rules: Vec<String>,
    pub unexpected_rules: Vec<String>,
    /// Whether the literal status and rule-ID set matched, including partial
    /// comparisons. Always check `state`: Partial is not a successful full
    /// assessment. None means no completed response could be compared.
    pub matches: Option<bool>,
    pub note: &'static str,
}

fn known_rules<'a>(
    ids: impl IntoIterator<Item = &'a str>,
) -> Result<BTreeSet<&'a str>, &'static str> {
    let mut result = BTreeSet::new();
    for id in ids {
        if !catalog::lookup(id).is_some_and(|rule| rule.source == "response-headers")
            || !result.insert(id)
        {
            return Err("unknown, non-header or duplicate verification rule ID");
        }
    }
    Ok(result)
}

fn partial_marker(id: &str) -> bool {
    id.starts_with("header.projection-") || matches!(id, "doc.type-unknown" | "cookie.unparsed")
}

/// Compare only status and known literal rule IDs; finding titles, details,
/// severity claims, request path, port and raw response are never returned.
/// Coverage markers can satisfy an explicit diagnostic expectation, but the
/// terminal state remains Partial even when the literal comparison matches.
pub fn evaluate(
    spec: &ProbeSpec,
    status: u16,
    elapsed_ms: u64,
    findings: &[Finding],
) -> Result<ProbeResult, &'static str> {
    if !(200..=599).contains(&status) || !(200..=599).contains(&spec.expected_status()) {
        return Err("verification requires a final HTTP status");
    }
    let expected = known_rules(spec.expected_rules().iter().map(String::as_str))?;
    let observed = known_rules(findings.iter().map(|f| f.id))?;
    let matched = status == spec.expected_status() && expected == observed;
    let partial = observed.iter().any(|id| partial_marker(id));
    let expected_partial = expected.iter().any(|id| partial_marker(id));
    let (state, note) = match (matched, partial) {
        (true, false) => (
            ProbeState::Matched,
            "Observed HTTP status and literal rule IDs match the declared expectation. This does not establish safety or vulnerability.",
        ),
        (true, true) => (
            ProbeState::Partial,
            "Literal status and rule IDs match, but coverage is incomplete. This is a partial comparison, not proof of safety or vulnerability.",
        ),
        (false, _) if partial || expected_partial => (
            ProbeState::Mismatched,
            "Observed status or literal rule IDs differ, and at least one rule set contains an incomplete-coverage marker. No conclusion about safety or vulnerability follows.",
        ),
        (false, _) => (
            ProbeState::Mismatched,
            "Observed status or literal rule IDs differ from the declared expectation. This is not proof of a vulnerability or remediation.",
        ),
    };
    Ok(ProbeResult {
        id: spec.id().to_owned(),
        state,
        status: Some(status),
        elapsed_ms: Some(elapsed_ms),
        expected_status: spec.expected_status(),
        expected_rules: expected.iter().map(|id| (*id).to_owned()).collect(),
        observed_rules: observed.iter().map(|id| (*id).to_owned()).collect(),
        missing_rules: expected
            .difference(&observed)
            .map(|id| (*id).to_owned())
            .collect(),
        unexpected_rules: observed
            .difference(&expected)
            .map(|id| (*id).to_owned())
            .collect(),
        matches: Some(matched),
        note,
    })
}

fn unassessed(spec: &ProbeSpec, state: ProbeState, note: &'static str) -> ProbeResult {
    let mut expected_rules = spec.expected_rules().to_vec();
    expected_rules.sort_unstable();
    ProbeResult {
        id: spec.id().to_owned(),
        state,
        status: None,
        elapsed_ms: None,
        expected_status: spec.expected_status(),
        expected_rules,
        observed_rules: Vec::new(),
        missing_rules: Vec::new(),
        unexpected_rules: Vec::new(),
        matches: None,
        note,
    }
}

/// No complete result was supplied. Do not retain or infer the failure cause,
/// endpoint, partial response, elapsed time or missing rule set.
pub fn error(spec: &ProbeSpec) -> ProbeResult {
    unassessed(
        spec,
        ProbeState::Error,
        "No completed valid response-header observation is available; expectations were not assessed.",
    )
}

pub fn cancelled(spec: &ProbeSpec) -> ProbeResult {
    unassessed(
        spec,
        ProbeState::Cancelled,
        "Cancelled before assessment; no response-header comparison was made.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Severity, headers};
    use serde_json::json;

    fn spec(status: u16, rules: &[&str]) -> ProbeSpec {
        let manifest = super::super::parse_manifest(
            &json!({
                "schema": 1,
                "case_id": "case-1",
                "probes": [{
                    "id": "probe-1",
                    "port": 39122,
                    "path": "/PRIVATE_ENDPOINT",
                    "expected_status": status,
                    "expected_rules": rules,
                }],
            })
            .to_string(),
        )
        .unwrap();
        manifest.probes()[0].clone()
    }

    fn findings(ids: &[&'static str], severity: Severity) -> Vec<Finding> {
        ids.iter()
            .map(|id| Finding {
                id,
                severity,
                title: "PRIVATE_TITLE",
                detail: "PRIVATE_DETAIL".into(),
            })
            .collect()
    }

    #[test]
    fn matching_literal_sets_is_independent_of_order_severity_and_text() {
        let spec = spec(404, &["mime.nosniff", "hsts.absent"]);
        let observations = findings(&["mime.nosniff", "hsts.absent"], Severity::Info);
        let reversed = findings(&["hsts.absent", "mime.nosniff"], Severity::High);
        let result = evaluate(&spec, 404, 9, &observations).unwrap();
        assert_eq!(result, evaluate(&spec, 404, 9, &reversed).unwrap());
        assert_eq!(result.state, ProbeState::Matched);
        assert_eq!(result.matches, Some(true));
        assert_eq!(result.status, Some(404));
        assert_eq!(result.elapsed_ms, Some(9));
        assert_eq!(result.expected_rules, ["hsts.absent", "mime.nosniff"]);
        assert_eq!(result.expected_rules, result.observed_rules);
        assert!(result.missing_rules.is_empty() && result.unexpected_rules.is_empty());
        let json = serde_json::to_string(&result).unwrap();
        assert!(!json.contains("PRIVATE") && !json.contains("39122"));
        assert!(json.contains("\"state\":\"matched\""));
    }

    #[test]
    fn status_and_rule_mismatches_are_independent() {
        let spec = spec(200, &["mime.nosniff", "hsts.absent"]);
        let status_mismatch = evaluate(
            &spec,
            204,
            3,
            &findings(&["hsts.absent", "mime.nosniff"], Severity::Info),
        )
        .unwrap();
        assert_eq!(status_mismatch.state, ProbeState::Mismatched);
        assert_eq!(status_mismatch.matches, Some(false));
        assert!(
            status_mismatch.missing_rules.is_empty() && status_mismatch.unexpected_rules.is_empty()
        );
        let rule_mismatch = evaluate(
            &spec,
            200,
            3,
            &findings(&["doc.csp", "hsts.absent", "cookie.secure"], Severity::Info),
        )
        .unwrap();
        assert_eq!(rule_mismatch.state, ProbeState::Mismatched);
        assert_eq!(rule_mismatch.matches, Some(false));
        assert_eq!(rule_mismatch.missing_rules, ["mime.nosniff"]);
        assert_eq!(rule_mismatch.unexpected_rules, ["cookie.secure", "doc.csp"]);
        assert_eq!(
            rule_mismatch.observed_rules,
            ["cookie.secure", "doc.csp", "hsts.absent"]
        );
    }

    #[test]
    fn expected_coverage_diagnostics_remain_partial_even_when_exact() {
        for id in [
            "header.projection-redacted",
            "header.projection-limited",
            "doc.type-unknown",
            "cookie.unparsed",
        ] {
            let expected = spec(200, &[id]);
            let result = evaluate(&expected, 200, 5, &findings(&[id], Severity::Info)).unwrap();
            assert_eq!(result.state, ProbeState::Partial);
            assert_eq!(result.matches, Some(true));
            assert!(result.note.contains("incomplete"));
            let wrong_status =
                evaluate(&expected, 201, 5, &findings(&[id], Severity::Info)).unwrap();
            assert_eq!(wrong_status.state, ProbeState::Mismatched);
            assert_eq!(wrong_status.matches, Some(false));
            assert!(wrong_status.note.contains("incomplete-coverage"));
            let unexpected_marker =
                evaluate(&spec(200, &[]), 200, 5, &findings(&[id], Severity::Info)).unwrap();
            assert_eq!(unexpected_marker.state, ProbeState::Mismatched);
            assert_eq!(unexpected_marker.unexpected_rules, [id]);
            assert!(unexpected_marker.note.contains("incomplete-coverage"));
        }
    }

    #[test]
    fn actual_analyzer_outputs_match_controls_without_implying_safety() {
        let hardened = "HTTP/1.1 200\nContent-Type: text/html\nStrict-Transport-Security: max-age=31536000\nX-Content-Type-Options: nosniff\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'\nReferrer-Policy: no-referrer\n\n";
        let complete = headers::analyze(hardened).unwrap();
        assert!(complete.is_empty());
        let result = evaluate(&spec(200, &[]), 200, 1, &complete).unwrap();
        assert_eq!(result.state, ProbeState::Matched);
        let missing_csp = hardened.replace(
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\n",
            "",
        );
        let incomplete = headers::analyze(&missing_csp).unwrap();
        let result =
            evaluate(&spec(200, &["doc.csp", "doc.framing"]), 200, 2, &incomplete).unwrap();
        assert_eq!(result.state, ProbeState::Matched);
        let projection = json!({
            "schema":1,"kind":"auditglass-header-projection","status":200,
            "limited":false,"edited":false,"fields":[
                {"name":"Content-Type","value":"text/html"},
                {"name":"Strict-Transport-Security","value":"max-age=31536000"},
                {"name":"X-Content-Type-Options","value":"nosniff"},
                {"name":"Referrer-Policy","value":"no-referrer"}
            ]
        });
        let projected = headers::analyze(&projection.to_string()).unwrap();
        let result = evaluate(
            &spec(200, &["header.projection-redacted"]),
            200,
            3,
            &projected,
        )
        .unwrap();
        assert_eq!(result.state, ProbeState::Partial);
        assert!(result.note.contains("not proof"));
    }

    #[test]
    fn no_result_is_not_a_missing_rule_assertion() {
        let spec = spec(200, &["mime.nosniff", "doc.csp"]);
        for (result, state) in [
            (error(&spec), ProbeState::Error),
            (cancelled(&spec), ProbeState::Cancelled),
        ] {
            assert_eq!(result.state, state);
            assert_eq!(result.status, None);
            assert_eq!(result.elapsed_ms, None);
            assert_eq!(result.matches, None);
            assert_eq!(result.expected_rules, ["doc.csp", "mime.nosniff"]);
            assert!(
                result.observed_rules.is_empty()
                    && result.missing_rules.is_empty()
                    && result.unexpected_rules.is_empty()
            );
            assert!(
                !serde_json::to_string(&result)
                    .unwrap()
                    .contains("PRIVATE_ENDPOINT")
            );
        }
    }

    #[test]
    fn rejects_invalid_status_unknown_duplicate_and_non_header_ids() {
        let spec = spec(200, &[]);
        for status in [0, 199, 600, u16::MAX] {
            assert!(evaluate(&spec, status, 1, &[]).is_err());
        }
        for ids in [
            vec!["PRIVATE_UNKNOWN"],
            vec!["browser.insecure-context"],
            vec!["advisory.exact-match"],
            vec!["hsts.absent", "hsts.absent"],
        ] {
            let error = evaluate(&spec, 200, 1, &findings(&ids, Severity::Info)).unwrap_err();
            assert!(!error.contains("PRIVATE"));
        }
    }
}
