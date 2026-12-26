//! Closed, deterministic local evidence plan. Skills are statically compiled
//! typed functions, not commands, targets, scripts, AI tools or discovery.
//! Missing, failed, excluded and cancelled steps cannot imply a clean result.

use crate::{Finding, advisory, assets, browser, exploit_refs, headers, intel, scope, sql_review};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Web,
    Code,
    Inventory,
    #[default]
    Full,
}

impl Profile {
    pub const ALL: [Self; 4] = [Self::Web, Self::Code, Self::Inventory, Self::Full];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Code => "code",
            Self::Inventory => "inventory",
            Self::Full => "full",
        }
    }

    /// Unknown IDs are never included, not even by the Full profile.
    pub fn includes(self, id: &str) -> bool {
        SKILLS
            .into_iter()
            .any(|skill| skill.id() == id && skill.included(self))
    }
}

/// Caller-side file admission can record a failed read without passing input
/// bytes. The Invalid reason is deliberately not copied to the plan report.
#[derive(Clone, Copy, Default)]
pub enum EvidenceInput<'a> {
    #[default]
    Missing,
    Text(&'a str),
    Invalid(&'static str),
}

#[derive(Clone, Copy, Default)]
pub struct Evidence<'a> {
    pub headers: EvidenceInput<'a>,
    pub browser: EvidenceInput<'a>,
    pub indicators: EvidenceInput<'a>,
    pub advisories: EvidenceInput<'a>,
    pub source: EvidenceInput<'a>,
    pub metadata: EvidenceInput<'a>,
    pub assets: EvidenceInput<'a>,
    /// Operator-selected canonical CVE IDs; only the metadata step uses them.
    pub cves: &'a [String],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Completed,
    Missing,
    Failed,
    Excluded,
    Cancelled,
}

#[derive(Debug, Clone, Serialize)]
pub struct StepReport {
    pub id: &'static str,
    pub title: &'static str,
    pub status: StepStatus,
    /// Number of emitted observations/aggregate items for completed steps only;
    /// counts across different evidence types are not a risk score.
    pub observation_count: usize,
    pub detail: &'static str,
    pub evidence: Option<Value>,
    /// SHA-256 of compact, key-sorted *sanitized result JSON*, never raw input.
    /// This does not establish input identity, authenticity or factual accuracy.
    pub result_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanReport {
    pub schema: u32,
    pub case_id: String,
    pub profile: Profile,
    pub steps: Vec<StepReport>,
    pub completed: usize,
    pub missing: usize,
    pub failed: usize,
    pub excluded: usize,
    pub cancelled: usize,
}

#[derive(Clone, Copy)]
enum Skill {
    Headers,
    Browser,
    Indicators,
    Advisories,
    SqlSource,
    CveReferences,
    Assets,
}

const SKILLS: [Skill; 7] = [
    Skill::Headers,
    Skill::Browser,
    Skill::Indicators,
    Skill::Advisories,
    Skill::SqlSource,
    Skill::CveReferences,
    Skill::Assets,
];

impl Skill {
    const fn id(self) -> &'static str {
        match self {
            Self::Headers => "headers",
            Self::Browser => "browser",
            Self::Indicators => "indicators",
            Self::Advisories => "advisories",
            Self::SqlSource => "sql-source",
            Self::CveReferences => "cve-references",
            Self::Assets => "assets",
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::Headers => "HTTP response headers",
            Self::Browser => "Browser inventory",
            Self::Indicators => "Local indicator count",
            Self::Advisories => "Local advisory comparison",
            Self::SqlSource => "Python SQL source review",
            Self::CveReferences => "Supplied CVE reference metadata",
            Self::Assets => "Owned asset inventory",
        }
    }

    const fn included(self, profile: Profile) -> bool {
        match profile {
            Profile::Full => true,
            Profile::Web => matches!(self, Self::Headers | Self::Browser | Self::Indicators),
            Profile::Code => matches!(
                self,
                Self::Advisories | Self::SqlSource | Self::CveReferences
            ),
            Profile::Inventory => matches!(
                self,
                Self::Indicators | Self::Advisories | Self::CveReferences | Self::Assets
            ),
        }
    }

    fn input<'a>(self, evidence: Evidence<'a>) -> EvidenceInput<'a> {
        match self {
            Self::Headers => evidence.headers,
            Self::Browser => evidence.browser,
            Self::Indicators => evidence.indicators,
            Self::Advisories => evidence.advisories,
            Self::SqlSource => evidence.source,
            Self::CveReferences => evidence.metadata,
            Self::Assets => evidence.assets,
        }
    }

    fn completed_detail(self) -> &'static str {
        match self {
            Self::Headers => {
                "Reviewed the supplied header block. Observations do not establish security or vulnerability."
            }
            Self::Browser => {
                "Reviewed supplied browser aggregates; missing measurements remain unknown."
            }
            Self::Indicators => {
                "Counted unique valid supplied indicators, without reporting values or assessing reputation."
            }
            Self::Advisories => {
                "Compared supplied exact component/version pairs; matches are not verified vulnerabilities."
            }
            Self::SqlSource => {
                "Reviewed candidate Python syntax; receiver, runtime data flow and injection are not established."
            }
            Self::CveReferences => {
                "Reported coverage for explicitly selected CVEs, including zero references; applicability is not established."
            }
            Self::Assets => {
                "Counted the latest supplied service observations for this case; reachability and freshness were not verified."
            }
        }
    }

    fn invalid_detail(self) -> &'static str {
        match self {
            Self::Headers => "Invalid or oversized response header evidence.",
            Self::Browser => "Invalid or oversized browser inventory.",
            Self::Indicators => "Invalid or oversized local indicator evidence.",
            Self::Advisories => "Invalid or oversized local advisory inventory.",
            Self::SqlSource => {
                "Python syntax review rejected invalid or excessive input, or did not complete."
            }
            Self::CveReferences => "Invalid or excessive metadata or explicit CVE selection.",
            Self::Assets => "Invalid or oversized asset inventory, or wrong case.",
        }
    }

    fn empty(self, status: StepStatus, detail: &'static str) -> StepReport {
        StepReport {
            id: self.id(),
            title: self.title(),
            status,
            observation_count: 0,
            detail,
            evidence: None,
            result_sha256: None,
        }
    }

    fn execute(self, case_id: &str, evidence: Evidence<'_>) -> StepReport {
        let input = match self.input(evidence) {
            EvidenceInput::Missing => {
                return self.empty(
                    StepStatus::Missing,
                    "No local artifact was supplied; not assessed.",
                );
            }
            EvidenceInput::Invalid(_) => {
                return self.empty(
                    StepStatus::Failed,
                    "The local artifact was not admitted; not assessed.",
                );
            }
            EvidenceInput::Text(input) => input,
        };
        if matches!(self, Self::CveReferences) && evidence.cves.is_empty() {
            return self.empty(
                StepStatus::Missing,
                "No explicit CVE selection was supplied; not assessed.",
            );
        }
        let max_bytes = if matches!(self, Self::CveReferences) {
            exploit_refs::MAX_METADATA_BYTES
        } else {
            scope::MAX_ARTIFACT_BYTES
        };
        if scope::validate_artifact(input.as_bytes(), max_bytes).is_err() {
            return self.empty(StepStatus::Failed, self.invalid_detail());
        }

        let (observation_count, value) = match self.analyze(case_id, input, evidence.cves) {
            Ok(result) => result,
            Err(()) => return self.empty(StepStatus::Failed, self.invalid_detail()),
        };
        // Build the sanitized canonical value before hashing and use that same
        // value as the only evidence retained in the report.
        let value = canonical(value);
        let Ok(bytes) = serde_json::to_vec(&value) else {
            return self.empty(
                StepStatus::Failed,
                "Could not encode the sanitized step result.",
            );
        };
        StepReport {
            id: self.id(),
            title: self.title(),
            status: StepStatus::Completed,
            observation_count,
            detail: self.completed_detail(),
            result_sha256: Some(format!("{:x}", Sha256::digest(&bytes))),
            evidence: Some(value),
        }
    }

    fn analyze(self, case_id: &str, input: &str, cves: &[String]) -> Result<(usize, Value), ()> {
        match self {
            Self::Headers => findings(headers::analyze(input).map_err(|_| ())?),
            Self::Browser => findings(browser::analyze(input).map_err(|_| ())?),
            Self::Advisories => findings(advisory::analyze(input).map_err(|_| ())?),
            Self::Indicators => {
                let mut unique = BTreeSet::new();
                // Unlike the standalone tolerant normalization command, a
                // plan must not silently turn invalid nonblank evidence into
                // a completed empty result. Never retain the accepted values
                // or any invalid line outside this bounded, local operation.
                for line in input.lines() {
                    if line.trim_matches([' ', '\t']).is_empty() {
                        continue;
                    }
                    unique.insert(intel::normalize_one(line).ok_or(())?);
                }
                let count = unique.len();
                Ok((
                    count,
                    serde_json::json!({"schema": 1, "unique_indicators": count}),
                ))
            }
            Self::SqlSource => {
                let assessment = sql_review::review(input).map_err(|_| ())?;
                if !assessment.parse_complete {
                    return Err(());
                }
                encoded(assessment.observations.len(), &assessment)
            }
            Self::CveReferences => {
                let report = exploit_refs::correlate(input, cves).map_err(|_| ())?;
                encoded(report.matches.len(), &report)
            }
            Self::Assets => {
                let inventory = assets::parse(input).map_err(|_| ())?;
                if inventory.case_id != case_id {
                    return Err(());
                }
                let summary = assets::summarize(&inventory);
                encoded(summary.services, &summary)
            }
        }
    }
}

fn encoded<T: Serialize>(count: usize, evidence: &T) -> Result<(usize, Value), ()> {
    serde_json::to_value(evidence)
        .map(|value| (count, value))
        .map_err(|_| ())
}

#[derive(Serialize)]
struct Findings {
    schema: u32,
    findings: Vec<Finding>,
}

fn findings(findings: Vec<Finding>) -> Result<(usize, Value), ()> {
    // All findings here were produced by a compiled analyzer, not parsed
    // external display text. Require their IDs to be in the local catalog.
    if findings
        .iter()
        .any(|f| crate::catalog::lookup(f.id).is_none())
    {
        return Err(());
    }
    encoded(
        findings.len(),
        &Findings {
            schema: 1,
            findings,
        },
    )
}

/// Canonical ordering for this fixed set of sanitized JSON schemas. Sorting
/// every object explicitly also avoids relying on the backing Map ordering if
/// serde_json's preserve_order feature is enabled by another dependency later.
/// Arrays retain their analyzer-defined semantic order; no floats are emitted.
fn canonical(value: Value) -> Value {
    match value {
        Value::Array(values) => Value::Array(values.into_iter().map(canonical).collect()),
        Value::Object(entries) => {
            let sorted: BTreeMap<_, _> = entries.into_iter().collect();
            Value::Object(
                sorted
                    .into_iter()
                    .map(|(key, value)| (key, canonical(value)))
                    .collect(),
            )
        }
        scalar => scalar,
    }
}

/// A pure plan: no I/O beyond the already-admitted local strings supplied by
/// the caller, no dynamic capabilities and no inputs outside the selected profile.
pub fn run(
    case_id: &str,
    profile: Profile,
    evidence: Evidence<'_>,
) -> Result<PlanReport, &'static str> {
    run_with_progress(case_id, profile, evidence, &mut |_| true)
}

/// Reports each terminal step in fixed order. Returning false from the callback
/// latches cancellation for remaining selected steps; exclusions stay excluded.
/// The current step is already complete and is never rerun. No partial analyzer
/// output is emitted on failures or cancellation; in-flight work is bounded by
/// its analyzer, with cancellation checked between steps.
pub fn run_with_progress(
    case_id: &str,
    profile: Profile,
    evidence: Evidence<'_>,
    progress: &mut dyn FnMut(&StepReport) -> bool,
) -> Result<PlanReport, &'static str> {
    scope::validate_case_id(case_id)?;
    let mut report = PlanReport {
        schema: 1,
        case_id: case_id.to_owned(),
        profile,
        steps: Vec::with_capacity(SKILLS.len()),
        completed: 0,
        missing: 0,
        failed: 0,
        excluded: 0,
        cancelled: 0,
    };
    let mut cancellation = false;
    for skill in SKILLS {
        let step = if !skill.included(profile) {
            skill.empty(StepStatus::Excluded, "Not selected by this profile.")
        } else if cancellation {
            skill.empty(
                StepStatus::Cancelled,
                "Cancelled before assessment; evidence was not inspected.",
            )
        } else {
            skill.execute(case_id, evidence)
        };
        match step.status {
            StepStatus::Completed => report.completed += 1,
            StepStatus::Missing => report.missing += 1,
            StepStatus::Failed => report.failed += 1,
            StepStatus::Excluded => report.excluded += 1,
            StepStatus::Cancelled => report.cancelled += 1,
        }
        if !progress(&step) {
            cancellation = true;
        }
        report.steps.push(step);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    const CLEAN_BROWSER: &str = r#"{"secure_context":true,"mixed_content_count":0,"third_party_script_count":0,"insecure_form_count":0,"password_form_count":0,"uses_third_party_cookies":false}"#;
    const ORDER: [&str; 7] = [
        "headers",
        "browser",
        "indicators",
        "advisories",
        "sql-source",
        "cve-references",
        "assets",
    ];
    fn check_totals(report: &PlanReport) {
        assert_eq!(report.steps.len(), 7);
        assert!(report.steps.iter().map(|s| s.id).eq(ORDER));
        assert_eq!(
            report.completed + report.missing + report.failed + report.excluded + report.cancelled,
            7
        );
        for step in &report.steps {
            if step.status == StepStatus::Completed {
                let value = step.evidence.as_ref().unwrap();
                let bytes = serde_json::to_vec(value).unwrap();
                assert_eq!(
                    step.result_sha256,
                    Some(format!("{:x}", Sha256::digest(bytes)))
                );
            } else {
                assert!(step.evidence.is_none() && step.result_sha256.is_none());
                assert_eq!(step.observation_count, 0);
            }
        }
    }

    #[test]
    fn exact_closed_profiles_and_order() {
        let expected = [
            vec!["headers", "browser", "indicators"],
            vec!["advisories", "sql-source", "cve-references"],
            vec!["indicators", "advisories", "cve-references", "assets"],
            ORDER.to_vec(),
        ];
        for (profile, ids) in Profile::ALL.into_iter().zip(expected) {
            assert_eq!(
                ORDER
                    .into_iter()
                    .filter(|id| profile.includes(id))
                    .collect::<Vec<_>>(),
                ids
            );
            assert!(!profile.includes("unknown"));
            let report = run("case-A", profile, Evidence::default()).unwrap();
            check_totals(&report);
            assert_eq!(report.missing, ids.len());
            assert_eq!(report.excluded, 7 - ids.len());
            assert_eq!(report.completed, 0);
        }
        assert_eq!(Profile::default(), Profile::Full);
    }

    #[test]
    fn completed_empty_is_not_missing_or_failed() {
        let evidence = Evidence {
            browser: EvidenceInput::Text(CLEAN_BROWSER),
            indicators: EvidenceInput::Text(" \t\r\n"),
            ..Default::default()
        };
        let report = run("case-A", Profile::Web, evidence).unwrap();
        assert_eq!(report.completed, 2);
        assert_eq!(report.missing, 1);
        assert_eq!(report.failed, 0);
        assert_eq!(report.steps[0].status, StepStatus::Missing);
        for step in &report.steps[1..3] {
            assert_eq!(step.status, StepStatus::Completed);
            assert_eq!(step.observation_count, 0);
        }
        check_totals(&report);
    }

    #[test]
    fn deterministic_sanitized_outputs_cover_all_skills() {
        let code = "secret_receiver.execute(f'PRIVATE_QUERY {secret_value}')";
        let assets = r#"{"schema":1,"case_id":"case-A","observations":[{"asset":"opaque-asset-secret","port":443,"transport":"tcp","product":"opaque-product","version":"1","observed_at":100}]}"#;
        let cves = vec!["CVE-2026-1234".to_owned(), "CVE-2026-4321".to_owned()];
        let evidence = Evidence {
            headers: EvidenceInput::Text(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: private-cookie=private-value\r\n\r\n",
            ),
            browser: EvidenceInput::Text(CLEAN_BROWSER),
            indicators: EvidenceInput::Text("private.example\nPRIVATE.example.\n192.0.2.1"),
            advisories: EvidenceInput::Text(r#"{"components":[],"advisories":[]}"#),
            source: EvidenceInput::Text(code),
            metadata: EvidenceInput::Text(
                "id,codes,description\n1,CVE-2026-1234,private-description\n",
            ),
            cves: &cves,
            assets: EvidenceInput::Text(assets),
        };
        let first = run("case-A", Profile::Full, evidence).unwrap();
        let other = run("case-A", Profile::Full, evidence).unwrap();
        check_totals(&first);
        assert_eq!(first.completed, 7);
        assert_eq!(
            serde_json::to_vec(&first).unwrap(),
            serde_json::to_vec(&other).unwrap()
        );
        assert_eq!(first.steps[2].observation_count, 2);
        assert_eq!(
            first.steps[2].evidence.as_ref().unwrap()["unique_indicators"].as_u64(),
            Some(2)
        );
        assert_eq!(first.steps[5].observation_count, 2); // coverage includes zero refs
        assert_eq!(first.steps[6].observation_count, 1);
        let json = serde_json::to_string(&first).unwrap();
        for secret in [
            "secret_receiver",
            "PRIVATE_QUERY",
            "secret_value",
            "private-cookie",
            "private-value",
            "private.example",
            "192.0.2.1",
            "opaque-asset-secret",
            "opaque-product",
            "private-description",
        ] {
            assert!(!json.contains(secret), "{secret} was retained");
        }
        // Different raw indicator values with identical sanitized count yield
        // the same digest, proving it is a result digest, not a raw-input receipt.
        let changed = Evidence {
            indicators: EvidenceInput::Text("other.example\n198.51.100.1"),
            ..evidence
        };
        assert_eq!(
            first.steps[2].result_sha256,
            run("case-A", Profile::Full, changed).unwrap().steps[2].result_sha256
        );
    }

    #[test]
    fn malformed_admission_or_case_conflict_never_looks_complete() {
        let requested = vec!["NOT-A-CVE".to_owned()];
        let report = run(
            "case-A",
            Profile::Full,
            Evidence {
                headers: EvidenceInput::Invalid("SENSITIVE_READ_ERROR"),
                browser: EvidenceInput::Text("not-json"),
                indicators: EvidenceInput::Text("example.invalid\nsecret=not-an-indicator"),
                advisories: EvidenceInput::Text("{}"),
                source: EvidenceInput::Text("cursor.execute("),
                metadata: EvidenceInput::Text("id,codes\n"),
                cves: &requested,
                assets: EvidenceInput::Text(r#"{"schema":1,"case_id":"case-B","observations":[]}"#),
            },
        )
        .unwrap();
        assert_eq!(report.failed, 7);
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("SENSITIVE_READ_ERROR")
        );
        check_totals(&report);
        let missing = run(
            "case-A",
            Profile::Code,
            Evidence {
                metadata: EvidenceInput::Text("malformed-but-no-selection"),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(missing.steps[5].status, StepStatus::Missing);
        assert!(run("bad/case", Profile::Full, Evidence::default()).is_err());
    }

    #[test]
    fn cancellation_latches_and_excluded_evidence_is_never_inspected() {
        let mut seen = Vec::new();
        // Cancel after the valid selected header step. The invalid selected
        // browser/indicator inputs must be marked Cancelled, not Failed.
        let report = run_with_progress(
            "case-A",
            Profile::Web,
            Evidence {
                headers: EvidenceInput::Text("HTTP/1.1 200 OK\nContent-Type: text/plain\n\n"),
                browser: EvidenceInput::Invalid("private"),
                indicators: EvidenceInput::Text("malformed"),
                advisories: EvidenceInput::Invalid("not selected"),
                source: EvidenceInput::Invalid("not selected"),
                metadata: EvidenceInput::Invalid("not selected"),
                assets: EvidenceInput::Invalid("not selected"),
                ..Default::default()
            },
            &mut |step| {
                seen.push((step.id, step.status));
                // Returning true later must not clear the first cancellation.
                step.id != "headers"
            },
        )
        .unwrap();
        assert_eq!(report.completed, 1);
        assert_eq!(report.cancelled, 2);
        assert_eq!(report.excluded, 4);
        assert_eq!(report.failed, 0);
        assert_eq!(
            seen,
            report
                .steps
                .iter()
                .map(|s| (s.id, s.status))
                .collect::<Vec<_>>()
        );
        check_totals(&report);
        let mut called = false;
        assert!(
            run_with_progress("bad/case", Profile::Full, Evidence::default(), &mut |_| {
                called = true;
                true
            })
            .is_err()
        );
        assert!(!called);
    }
}
