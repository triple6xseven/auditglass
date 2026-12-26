//! Deterministic differences between supplied, validated case summaries.
//! Structural changes and comparison coverage are separate dimensions:
//! a missing observation or report must never be treated as remediation.

use super::{CaseFile, ExternalSnapshot, ExternalSummary, PlanSnapshot, Step};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const LIMITATION: &str = "This compares supplied summaries and sanitized result digests only. An absent step, report or CVE is not proof of remediation. Equal digests do not establish original input identity, scope, coverage, or authenticity. Different plan profiles are incomparable as a plan; nonzero scanner section counts permit observed CVE set differences but do not establish identical scan scope.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Added,
    Missing,
    Same,
    Changed,
}
impl Change {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Missing => "missing",
            Self::Same => "same",
            Self::Changed => "changed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    /// Both steps completed in the same profile: compare supplied observations
    /// and sanitized output digests, not original inputs or ground truth.
    Observations,
    /// Both step entries exist but at least one is not completed.
    CoverageOnly,
    /// Both entries exist, but the enclosing plan profiles differ.
    IncomparableProfile,
    /// A step or the enclosing plan is absent on one side.
    AbsentSide,
}
impl Basis {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Observations => "observations",
            Self::CoverageOnly => "coverage_only",
            Self::IncomparableProfile => "incomparable_profile",
            Self::AbsentSide => "absent_side",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileRelation {
    Same,
    Changed,
    BeforeOnly,
    AfterOnly,
    Neither,
}
impl ProfileRelation {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::Changed => "changed",
            Self::BeforeOnly => "before_only",
            Self::AfterOnly => "after_only",
            Self::Neither => "neither",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StepState {
    pub status: String,
    pub observations: usize,
    pub digest: Option<String>,
}
impl From<&Step> for StepState {
    fn from(step: &Step) -> Self {
        Self {
            status: step.status.clone(),
            observations: step.observations,
            digest: step.digest.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StepDiff {
    pub id: String,
    /// Structural equality/difference of the supplied step snapshots.
    pub change: Change,
    /// When not Observations, equality does not imply equal observed results.
    pub basis: Basis,
    pub before: Option<StepState>,
    pub after: Option<StepState>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PlanCounts {
    pub added: usize,
    pub missing: usize,
    pub same: usize,
    pub changed: usize,
    /// Counts of step pairs in each comparison basis, not summed findings.
    pub observations: usize,
    pub coverage_only: usize,
    pub incomparable_profile: usize,
    pub absent_side: usize,
}
impl PlanCounts {
    fn record(&mut self, change: Change, basis: Basis) {
        match change {
            Change::Added => self.added += 1,
            Change::Missing => self.missing += 1,
            Change::Same => self.same += 1,
            Change::Changed => self.changed += 1,
        }
        match basis {
            Basis::Observations => self.observations += 1,
            Basis::CoverageOnly => self.coverage_only += 1,
            Basis::IncomparableProfile => self.incomparable_profile += 1,
            Basis::AbsentSide => self.absent_side += 1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlanDiff {
    pub before_profile: Option<String>,
    pub after_profile: Option<String>,
    pub profile_relation: ProfileRelation,
    pub steps: Vec<StepDiff>,
    pub counts: PlanCounts,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExternalCounts {
    pub records: usize,
    pub info: usize,
    pub low: usize,
    pub medium: usize,
    pub high: usize,
    pub critical: usize,
    pub unknown: usize,
    pub components: usize,
    pub result_sections: usize,
    /// Number of unique canonical CVE IDs, not affected component count.
    pub cves: usize,
}
impl From<&ExternalSummary> for ExternalCounts {
    fn from(summary: &ExternalSummary) -> Self {
        Self {
            records: summary.records,
            info: summary.info,
            low: summary.low,
            medium: summary.medium,
            high: summary.high,
            critical: summary.critical,
            unknown: summary.unknown,
            components: summary.components,
            result_sections: summary.result_sections,
            cves: summary.cves.len(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExternalDiff {
    pub format: String,
    /// Equality/difference of the supplied normalized summary only.
    pub change: Change,
    pub before: Option<ExternalCounts>,
    pub after: Option<ExternalCounts>,
    /// Both sides supply at least one recognized result section. This is
    /// enough to describe their observed sets, not to assert equal scan scope.
    pub cve_sets_observed: bool,
    /// None means unknown comparison coverage; Some([]) means no additions
    /// were observed in the two supplied sets.
    pub added_cves: Option<Vec<String>>,
    /// None means unknown comparison coverage; Some labels means absent from
    /// the later supplied set, not patched or verified absent in the system.
    pub not_observed_cves: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CaseDiff {
    pub schema: u32,
    pub case_id: String,
    pub plan: PlanDiff,
    pub external: Vec<ExternalDiff>,
    pub limitation: &'static str,
}

fn step_index(plan: Option<&PlanSnapshot>) -> Result<BTreeMap<&str, &Step>, &'static str> {
    let mut index = BTreeMap::new();
    if let Some(plan) = plan {
        for step in &plan.steps {
            if index.insert(step.id.as_str(), step).is_some() {
                return Err("duplicate case plan step ID");
            }
        }
    }
    Ok(index)
}

fn plan_diff(
    before: Option<&PlanSnapshot>,
    after: Option<&PlanSnapshot>,
) -> Result<PlanDiff, &'static str> {
    let profile_relation = match (before, after) {
        (Some(b), Some(a)) if b.profile == a.profile => ProfileRelation::Same,
        (Some(_), Some(_)) => ProfileRelation::Changed,
        (Some(_), None) => ProfileRelation::BeforeOnly,
        (None, Some(_)) => ProfileRelation::AfterOnly,
        (None, None) => ProfileRelation::Neither,
    };
    let before_index = step_index(before)?;
    let after_index = step_index(after)?;
    let keys: BTreeSet<_> = before_index
        .keys()
        .chain(after_index.keys())
        .copied()
        .collect();
    let mut counts = PlanCounts::default();
    let mut steps = Vec::with_capacity(keys.len());
    for id in keys {
        let b = before_index.get(id).copied();
        let a = after_index.get(id).copied();
        let (change, basis) = match (b, a) {
            (Some(b), Some(a)) => {
                let change = if b.status == a.status
                    && b.observations == a.observations
                    && b.digest == a.digest
                {
                    Change::Same
                } else {
                    Change::Changed
                };
                let basis = if profile_relation == ProfileRelation::Changed {
                    Basis::IncomparableProfile
                } else if b.status == "completed" && a.status == "completed" {
                    Basis::Observations
                } else {
                    Basis::CoverageOnly
                };
                (change, basis)
            }
            (Some(_), None) => (Change::Missing, Basis::AbsentSide),
            (None, Some(_)) => (Change::Added, Basis::AbsentSide),
            (None, None) => unreachable!("union of step keys contains no absent pair"),
        };
        counts.record(change, basis);
        steps.push(StepDiff {
            id: id.into(),
            change,
            basis,
            before: b.map(StepState::from),
            after: a.map(StepState::from),
        });
    }
    Ok(PlanDiff {
        before_profile: before.map(|p| p.profile.clone()),
        after_profile: after.map(|p| p.profile.clone()),
        profile_relation,
        steps,
        counts,
    })
}

fn external_index(
    files: &[ExternalSnapshot],
) -> Result<BTreeMap<&str, &ExternalSnapshot>, &'static str> {
    let mut index = BTreeMap::new();
    for file in files {
        if index.insert(file.format.as_str(), file).is_some() {
            return Err("duplicate external source format");
        }
    }
    Ok(index)
}

// The validated case parser checks canonical IDs. Repeat the small output
// boundary check here so direct callers cannot turn arbitrary string fields
// into an emitted CVE delta.
fn cve_set(summary: &ExternalSummary) -> Result<BTreeSet<&str>, &'static str> {
    let mut set = BTreeSet::new();
    for id in &summary.cves {
        let Some((year, serial)) = id.strip_prefix("CVE-").and_then(|s| s.split_once('-')) else {
            return Err("invalid external CVE identifier");
        };
        if year.len() != 4
            || !year.bytes().all(|b| b.is_ascii_digit())
            || !(4..=19).contains(&serial.len())
            || !serial.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("invalid external CVE identifier");
        }
        if !set.insert(id.as_str()) {
            return Err("duplicate external CVE identifier");
        }
    }
    Ok(set)
}

fn external_diff(
    before: &[ExternalSnapshot],
    after: &[ExternalSnapshot],
) -> Result<Vec<ExternalDiff>, &'static str> {
    let before = external_index(before)?;
    let after = external_index(after)?;
    let keys: BTreeSet<_> = before.keys().chain(after.keys()).copied().collect();
    let mut diff = Vec::with_capacity(keys.len());
    for format in keys {
        let b = before.get(format).copied();
        let a = after.get(format).copied();
        let b_counts = b.map(|s| ExternalCounts::from(&s.summary));
        let a_counts = a.map(|s| ExternalCounts::from(&s.summary));
        let b_set = b.map(|s| cve_set(&s.summary)).transpose()?;
        let a_set = a.map(|s| cve_set(&s.summary)).transpose()?;
        let change = match (b, a) {
            (Some(b), Some(a)) => {
                if b.schema == a.schema && b_counts == a_counts && b_set == a_set {
                    Change::Same
                } else {
                    Change::Changed
                }
            }
            (Some(_), None) => Change::Missing,
            (None, Some(_)) => Change::Added,
            (None, None) => unreachable!("union of external keys contains no absent pair"),
        };
        let observed = b_counts.as_ref().is_some_and(|s| s.result_sections > 0)
            && a_counts.as_ref().is_some_and(|s| s.result_sections > 0);
        let (added_cves, not_observed_cves) = match (&b_set, &a_set) {
            (Some(b), Some(a)) if observed => (
                Some(a.difference(b).map(|id| (*id).to_owned()).collect()),
                Some(b.difference(a).map(|id| (*id).to_owned()).collect()),
            ),
            _ => (None, None),
        };
        diff.push(ExternalDiff {
            format: format.into(),
            change,
            before: b_counts,
            after: a_counts,
            cve_sets_observed: observed,
            added_cves,
            not_observed_cves,
        });
    }
    Ok(diff)
}

/// Compare validated case files (from parse/read_case/build_paths). Never
/// accesses the original evidence, network or filesystem. As these types
/// are public, refuse duplicate keys and invalid emitted CVE IDs instead of
/// silently collapsing inconsistent direct-call inputs.
pub fn compare(before: &CaseFile, after: &CaseFile) -> Result<CaseDiff, &'static str> {
    if before.schema != 1 || after.schema != 1 {
        return Err("unsupported case schema");
    }
    if before.case_id != after.case_id {
        return Err("case IDs differ");
    }
    crate::scope::validate_case_id(&before.case_id)?;
    Ok(CaseDiff {
        schema: 1,
        case_id: before.case_id.clone(),
        plan: plan_diff(before.plan.as_ref(), after.plan.as_ref())?,
        external: external_diff(&before.external, &after.external)?,
        limitation: LIMITATION,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn step(id: &str, status: &str, observations: usize, digest: Option<char>) -> Step {
        Step {
            id: id.into(),
            status: status.into(),
            observations,
            digest: digest.map(|c| c.to_string().repeat(64)),
        }
    }

    fn plan(profile: &str, steps: Vec<Step>) -> PlanSnapshot {
        PlanSnapshot {
            profile: profile.into(),
            steps,
        }
    }

    fn external(format: &str, sections: usize, cves: &[&str]) -> ExternalSnapshot {
        ExternalSnapshot {
            schema: 1,
            format: format.into(),
            summary: ExternalSummary {
                records: cves.len(),
                info: 0,
                low: cves.len(),
                medium: 0,
                high: 0,
                critical: 0,
                unknown: 0,
                components: 2,
                result_sections: sections,
                cves: cves.iter().map(|s| (*s).into()).collect(),
            },
        }
    }

    fn case(plan: Option<PlanSnapshot>, external: Vec<ExternalSnapshot>) -> CaseFile {
        CaseFile {
            schema: 1,
            case_id: "DEMO".into(),
            plan,
            external,
        }
    }

    #[test]
    fn coverage_and_observation_changes_are_independent_and_sorted() {
        let before = case(
            Some(plan(
                "full",
                vec![
                    step("sql-source", "completed", 2, Some('a')),
                    step("headers", "completed", 1, Some('b')),
                    step("advisories", "missing", 0, None),
                    step("assets", "failed", 0, None),
                ],
            )),
            vec![],
        );
        let after = case(
            Some(plan(
                "full",
                vec![
                    step("indicators", "completed", 1, Some('c')),
                    step("assets", "failed", 0, None),
                    step("advisories", "completed", 0, Some('a')),
                    step("headers", "completed", 1, Some('b')),
                ],
            )),
            vec![],
        );
        let diff = compare(&before, &after).unwrap().plan;
        assert_eq!(diff.profile_relation, ProfileRelation::Same);
        assert_eq!(
            diff.steps
                .iter()
                .map(|s| (s.id.as_str(), s.change, s.basis))
                .collect::<Vec<_>>(),
            [
                ("advisories", Change::Changed, Basis::CoverageOnly),
                ("assets", Change::Same, Basis::CoverageOnly),
                ("headers", Change::Same, Basis::Observations),
                ("indicators", Change::Added, Basis::AbsentSide),
                ("sql-source", Change::Missing, Basis::AbsentSide),
            ]
        );
        assert_eq!(diff.steps[0].before.as_ref().unwrap().status, "missing");
        assert_eq!(diff.steps[0].after.as_ref().unwrap().observations, 0);
        assert!(diff.steps[3].before.is_none());
        assert_eq!(
            diff.steps[4].before.as_ref().unwrap().digest,
            Some("a".repeat(64))
        );
        assert!(diff.steps[4].after.is_none());
        assert_eq!(
            diff.counts,
            PlanCounts {
                added: 1,
                missing: 1,
                same: 2,
                changed: 1,
                observations: 1,
                coverage_only: 2,
                incomparable_profile: 0,
                absent_side: 2,
            }
        );
    }

    #[test]
    fn completed_count_or_digest_difference_is_changed_not_remediated() {
        let before = case(
            Some(plan(
                "web",
                vec![
                    step("headers", "completed", 3, Some('a')),
                    step("indicators", "completed", 1, Some('c')),
                ],
            )),
            vec![],
        );
        let after = case(
            Some(plan(
                "web",
                vec![
                    step("headers", "completed", 3, Some('b')),
                    step("indicators", "completed", 0, Some('d')),
                ],
            )),
            vec![],
        );
        let diff = compare(&before, &after).unwrap();
        assert_eq!(diff.plan.counts.changed, 2);
        assert_eq!(diff.plan.counts.observations, 2);
        assert!(
            diff.plan
                .steps
                .iter()
                .all(|s| s.basis == Basis::Observations)
        );
        assert!(diff.limitation.contains("not proof of remediation"));
    }

    #[test]
    fn profile_change_and_missing_plan_have_separate_basis() {
        let before = case(
            Some(plan(
                "web",
                vec![step("headers", "completed", 1, Some('a'))],
            )),
            vec![],
        );
        let after = case(
            Some(plan("code", vec![step("headers", "excluded", 0, None)])),
            vec![],
        );
        let diff = compare(&before, &after).unwrap().plan;
        assert_eq!(diff.profile_relation, ProfileRelation::Changed);
        assert_eq!(diff.steps[0].basis, Basis::IncomparableProfile);
        assert_eq!(diff.steps[0].change, Change::Changed);
        assert_eq!(diff.counts.incomparable_profile, 1);
        let absent = case(None, vec![external("trivy", 0, &[])]);
        let forward = compare(&before, &absent).unwrap().plan;
        assert_eq!(forward.profile_relation, ProfileRelation::BeforeOnly);
        assert!(forward.after_profile.is_none());
        assert_eq!(forward.steps[0].change, Change::Missing);
        assert_eq!(forward.steps[0].basis, Basis::AbsentSide);
        let reverse = compare(&absent, &before).unwrap().plan;
        assert_eq!(reverse.profile_relation, ProfileRelation::AfterOnly);
        assert_eq!(reverse.steps[0].change, Change::Added);
        assert_eq!(
            compare(&absent, &absent).unwrap().plan.profile_relation,
            ProfileRelation::Neither
        );
    }

    #[test]
    fn cve_deltas_require_observed_sections_and_keep_missing_distinct() {
        let before = case(
            None,
            vec![
                external("trivy", 1, &["CVE-2026-3000", "CVE-2026-1000"]),
                external("sarif", 0, &[]),
                external("cyclonedx", 1, &[]),
            ],
        );
        let after = case(
            None,
            vec![
                external("zap", 1, &["CVE-2026-9000"]),
                external("trivy", 2, &["CVE-2026-2000", "CVE-2026-3000"]),
                external("sarif", 1, &["CVE-2026-4000"]),
            ],
        );
        let diff = compare(&before, &after).unwrap();
        assert_eq!(
            diff.external
                .iter()
                .map(|x| (x.format.as_str(), x.change))
                .collect::<Vec<_>>(),
            [
                ("cyclonedx", Change::Missing),
                ("sarif", Change::Changed),
                ("trivy", Change::Changed),
                ("zap", Change::Added)
            ]
        );
        for index in [0, 1, 3] {
            let item = &diff.external[index];
            assert!(!item.cve_sets_observed);
            assert!(item.added_cves.is_none());
            assert!(item.not_observed_cves.is_none());
        }
        let trivy = &diff.external[2];
        assert!(trivy.cve_sets_observed);
        assert_eq!(trivy.added_cves, Some(vec!["CVE-2026-2000".into()]));
        assert_eq!(trivy.not_observed_cves, Some(vec!["CVE-2026-1000".into()]));
        assert_eq!(trivy.before.as_ref().unwrap().result_sections, 1);
        assert_eq!(trivy.after.as_ref().unwrap().result_sections, 2);

        let same_a = case(
            None,
            vec![external("trivy", 1, &["CVE-2026-3000", "CVE-2026-1000"])],
        );
        let same_b = case(
            None,
            vec![external("trivy", 1, &["CVE-2026-1000", "CVE-2026-3000"])],
        );
        let same = compare(&same_a, &same_b).unwrap();
        assert_eq!(same.external[0].change, Change::Same);
        assert_eq!(same.external[0].added_cves, Some(vec![]));
        assert_eq!(same.external[0].not_observed_cves, Some(vec![]));

        let json = serde_json::to_value(diff).unwrap();
        assert_eq!(json["external"][0]["added_cves"], json!(null));
        assert_eq!(
            json["external"][2]["not_observed_cves"],
            json!(["CVE-2026-1000"])
        );
    }

    #[test]
    fn invalid_direct_call_keys_and_mismatched_cases_fail_closed() {
        let valid = case(None, vec![external("trivy", 1, &[])]);
        let mut other = valid.clone();
        other.case_id = "OTHER".into();
        assert!(compare(&valid, &other).is_err());
        let duplicate_external = case(
            None,
            vec![external("trivy", 1, &[]), external("trivy", 1, &[])],
        );
        assert!(compare(&valid, &duplicate_external).is_err());
        let duplicate_step = case(
            Some(plan(
                "full",
                vec![
                    step("headers", "missing", 0, None),
                    step("headers", "failed", 0, None),
                ],
            )),
            vec![],
        );
        assert!(compare(&valid, &duplicate_step).is_err());
        let invalid = case(None, vec![external("trivy", 1, &["CANARY_SECRET"])]);
        let error = compare(&valid, &invalid).unwrap_err();
        assert!(!error.contains("CANARY_SECRET"));
        let duplicate_cve = case(
            None,
            vec![external("trivy", 1, &["CVE-2026-1234", "CVE-2026-1234"])],
        );
        assert!(compare(&valid, &duplicate_cve).is_err());
    }
}
