#![forbid(unsafe_code)]
use serde::Serialize;

pub mod advisory;
pub mod artifact;
pub mod assets;
pub mod browser;
pub mod bundle;
pub mod cases;
pub mod catalog;
pub mod compare;
pub mod config;
pub mod exploit_refs;
mod header_projection;
pub mod headers;
pub mod imports;
pub mod intel;
pub mod lab;
pub mod mcp;
pub mod plan;
pub mod plan_io;
pub mod receipt;
pub mod report;
pub mod review_run;
pub mod sca;
pub mod scope;
pub mod snapshot;
pub mod source_review;
pub mod sql_review;
pub mod verification;
pub mod web_evidence;
pub mod web_evidence_diff;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}
impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: u32,
    pub case_id: String,
    pub findings: Vec<Finding>,
    pub indicators: Vec<String>,
}

pub struct Inputs<'a> {
    pub case_id: &'a str,
    pub headers: Option<&'a str>,
    pub browser: Option<&'a str>,
    pub indicators: Option<&'a str>,
}

/// Pure analysis; input is explicitly supplied by the operator. No network or command execution.
pub fn analyze(inputs: Inputs<'_>) -> Result<Report, &'static str> {
    analyze_with_advisories(inputs, None)
}

/// Extends the v1 analysis input without breaking the existing library entry point.
/// Advisory evidence is user-supplied and exact-version only.
pub fn analyze_with_advisories(
    inputs: Inputs<'_>,
    advisory_input: Option<&str>,
) -> Result<Report, &'static str> {
    scope::validate_case_id(inputs.case_id)?;
    if inputs.headers.is_none()
        && inputs.browser.is_none()
        && inputs.indicators.is_none()
        && advisory_input.is_none()
    {
        return Err("at least one local artifact is required");
    }
    let mut findings = Vec::new();
    if let Some(h) = inputs.headers {
        scope::validate_text(h, scope::MAX_ARTIFACT_BYTES)?;
        findings.extend(headers::analyze(h)?);
    }
    if let Some(b) = inputs.browser {
        scope::validate_text(b, scope::MAX_ARTIFACT_BYTES)?;
        findings.extend(browser::analyze(b)?);
    }
    if let Some(a) = advisory_input {
        scope::validate_text(a, scope::MAX_ARTIFACT_BYTES)?;
        findings.extend(advisory::analyze(a)?);
    }
    let indicators = match inputs.indicators {
        Some(i) => {
            scope::validate_text(i, scope::MAX_ARTIFACT_BYTES)?;
            intel::normalize(i)
        }
        None => Vec::new(),
    };
    findings.sort_by_key(|f| f.id);
    Ok(Report {
        schema: 1,
        case_id: inputs.case_id.to_owned(),
        findings,
        indicators,
    })
}
