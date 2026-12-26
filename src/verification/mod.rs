//! Typed, deterministic local lab verification contracts and results.
//! The core never sends a request. A manifest contains a finite list of
//! explicitly selected numeric-loopback endpoints and literal expected
//! diagnostic rule sets. Matching an expected observation is not a
//! vulnerability verdict, exploit, or certification of safety.
use crate::{Finding, Severity, catalog};
use serde::Serialize;

mod eval;
mod schema;
pub use eval::{ProbeResult, ProbeState, cancelled, error, evaluate};
pub use schema::{LabManifest, MAX_MANIFEST_BYTES, ProbeSpec, parse_manifest};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LabReport {
    pub schema: u32,
    pub case_id: String,
    pub probes: Vec<ProbeResult>,
    pub matched: usize,
    pub mismatched: usize,
    pub partial: usize,
    pub errors: usize,
    pub cancelled: usize,
}

/// Normalize and validate executor events before publishing the report.
/// Rebuild all derived data from the admitted manifest and the observed
/// status/rule identifiers; no arbitrary executor text or target is retained.
pub fn report(
    manifest: &LabManifest,
    results: Vec<ProbeResult>,
) -> Result<LabReport, &'static str> {
    if manifest.probes().len() != results.len() {
        return Err("verification result count does not match manifest");
    }
    let mut matched = 0;
    let mut mismatched = 0;
    let mut partial = 0;
    let mut errors = 0;
    let mut cancelled_count = 0;
    let mut probes = Vec::with_capacity(results.len());
    for (spec, result) in manifest.probes().iter().zip(results) {
        let canonical = match result.state {
            ProbeState::Error => error(spec),
            ProbeState::Cancelled => cancelled(spec),
            _ => {
                let findings = result
                    .observed_rules
                    .iter()
                    .map(|id| {
                        let rule = catalog::lookup(id)
                            .filter(|r| r.source == "response-headers")
                            .ok_or("verification result contains unknown header rule")?;
                        Ok(Finding {
                            id: rule.id,
                            severity: Severity::Info,
                            title: "",
                            detail: String::new(),
                        })
                    })
                    .collect::<Result<Vec<_>, &'static str>>()?;
                evaluate(
                    spec,
                    result.status.ok_or("verification result lacks status")?,
                    result
                        .elapsed_ms
                        .ok_or("verification result lacks timing")?,
                    &findings,
                )?
            }
        };
        if canonical != result {
            return Err("verification result is inconsistent with manifest or observations");
        }
        match canonical.state {
            ProbeState::Matched => matched += 1,
            ProbeState::Mismatched => mismatched += 1,
            ProbeState::Partial => partial += 1,
            ProbeState::Error => errors += 1,
            ProbeState::Cancelled => cancelled_count += 1,
        }
        probes.push(canonical);
    }
    Ok(LabReport {
        schema: 1,
        case_id: manifest.case_id().to_owned(),
        probes,
        matched,
        mismatched,
        partial,
        errors,
        cancelled: cancelled_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_rejects_missing_reordered_or_fabricated_derived_fields() {
        let manifest=parse_manifest(r#"{"schema":1,"case_id":"lab","probes":[{"id":"a","port":8001,"path":"/","expected_status":200,"expected_rules":[]},{"id":"b","port":8002,"path":"/","expected_status":200,"expected_rules":[]}]}"#).unwrap();
        let a = evaluate(&manifest.probes()[0], 200, 1, &[]).unwrap();
        let b = cancelled(&manifest.probes()[1]);
        assert!(report(&manifest, vec![a.clone()]).is_err());
        assert!(report(&manifest, vec![b.clone(), a.clone()]).is_err());
        let mut forged = a.clone();
        forged.note = "raw unrelated text";
        assert!(report(&manifest, vec![forged, b.clone()]).is_err());
        let complete = report(&manifest, vec![a, b]).unwrap();
        assert_eq!((complete.matched, complete.cancelled), (1, 1));
        assert_eq!(complete.probes.len(), 2);
    }
}
