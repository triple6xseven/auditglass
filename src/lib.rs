#![forbid(unsafe_code)]
use serde::Serialize;

pub mod browser;
pub mod headers;
pub mod intel;
pub mod report;
pub mod scope;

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
    scope::validate_case_id(inputs.case_id)?;
    if inputs.headers.is_none() && inputs.browser.is_none() && inputs.indicators.is_none() {
        return Err("at least one local artifact is required");
    }
    let mut findings = Vec::new();
    if let Some(h) = inputs.headers {
        scope::validate_artifact(h.as_bytes(), scope::MAX_ARTIFACT_BYTES)?;
        findings.extend(headers::analyze(h)?);
    }
    if let Some(b) = inputs.browser {
        scope::validate_artifact(b.as_bytes(), scope::MAX_ARTIFACT_BYTES)?;
        findings.extend(browser::analyze(b)?);
    }
    let indicators = match inputs.indicators {
        Some(i) => {
            scope::validate_artifact(i.as_bytes(), scope::MAX_ARTIFACT_BYTES)?;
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
