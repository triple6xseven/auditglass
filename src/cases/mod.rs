//! Explicit, portable case index containing normalized evidence summaries only.
//! No hidden persistence or discovery. A digest binds supplied normalized
//! bytes; it is not proof of authenticity, scope, coverage, or remediation.
use crate::{artifact, imports, scope};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

mod diff;
mod external_snapshot;
mod plan_snapshot;
pub use diff::{CaseDiff, ExternalCounts, StepState, compare};
pub use external_snapshot::{ExternalSnapshot, ExternalSummary};
pub use plan_snapshot::{PlanSnapshot, Step};

pub const MAX_CASE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct CaseFile {
    pub schema: u32,
    pub case_id: String,
    pub plan: Option<PlanSnapshot>,
    pub external: Vec<ExternalSnapshot>,
}

#[derive(Clone, Debug, Default)]
pub struct CasePaths {
    pub plan: Option<PathBuf>,
    pub external: Vec<PathBuf>,
}

fn read_value(path: &Path, bound: usize) -> Result<Value, &'static str> {
    let source = artifact::read_text(path, bound)?;
    imports::strict_value(&source, bound)
}

fn assemble(
    case_id: &str,
    plan: Option<PlanSnapshot>,
    mut external: Vec<ExternalSnapshot>,
) -> Result<CaseFile, &'static str> {
    scope::validate_case_id(case_id)?;
    if plan.is_none() && external.is_empty() {
        return Err("select at least one normalized evidence source");
    }
    if external.len() > 4 {
        return Err("too many external summaries");
    }
    external.sort_by(|a, b| a.format.cmp(&b.format));
    let mut formats = BTreeSet::new();
    if external
        .iter()
        .any(|entry| !formats.insert(entry.format.as_str()))
    {
        return Err("duplicate external source format");
    }
    Ok(CaseFile {
        schema: 1,
        case_id: case_id.to_owned(),
        plan,
        external,
    })
}

/// Read each explicitly selected normalized artifact once, with bounded local
/// file admission. A partially invalid case is never returned.
pub fn build_paths(case_id: &str, paths: &CasePaths) -> Result<CaseFile, &'static str> {
    build_paths_inner(case_id, paths, None)
}

/// CLI format-specific slots must match the corresponding imported source,
/// not just the set after canonical sorting.
pub fn build_paths_expected(
    case_id: &str,
    paths: &CasePaths,
    expected: &[&str],
) -> Result<CaseFile, &'static str> {
    if expected.len() != paths.external.len() {
        return Err("invalid external format slots");
    }
    build_paths_inner(case_id, paths, Some(expected))
}

fn build_paths_inner(
    case_id: &str,
    paths: &CasePaths,
    expected: Option<&[&str]>,
) -> Result<CaseFile, &'static str> {
    scope::validate_case_id(case_id)?;
    if paths.external.len() > 4 {
        return Err("too many external summaries");
    }
    let plan = paths
        .plan
        .as_ref()
        .map(|p| {
            let v = read_value(p, MAX_SOURCE_BYTES)?;
            plan_snapshot::from_plan(&v, case_id)
        })
        .transpose()?;
    let external = paths
        .external
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let report = external_snapshot::parse(&read_value(p, MAX_SOURCE_BYTES)?)?;
            if expected.is_some_and(|formats| formats[i] != report.format) {
                return Err("external summary format does not match selected slot");
            }
            Ok(report)
        })
        .collect::<Result<Vec<_>, _>>()?;
    assemble(case_id, plan, external)
}

pub fn parse(input: &str) -> Result<CaseFile, &'static str> {
    let value = imports::strict_value(input, MAX_CASE_BYTES)?;
    let root = value.as_object().ok_or("case must be an object")?;
    if root.len() != 4 || root.get("schema").and_then(Value::as_u64) != Some(1) {
        return Err("unsupported case schema");
    }
    let case_id = root
        .get("case_id")
        .and_then(Value::as_str)
        .ok_or("invalid case id")?;
    scope::validate_case_id(case_id)?;
    let plan = match root.get("plan").ok_or("missing plan field")? {
        Value::Null => None,
        v => Some(plan_snapshot::from_snapshot(v)?),
    };
    let ext = root
        .get("external")
        .and_then(Value::as_array)
        .ok_or("invalid external summaries")?;
    if ext.len() > 4 {
        return Err("too many external summaries");
    }
    let external = ext
        .iter()
        .map(external_snapshot::parse)
        .collect::<Result<Vec<_>, _>>()?;
    assemble(case_id, plan, external)
}

pub fn read_case(path: &Path) -> Result<CaseFile, &'static str> {
    parse(&artifact::read_text(path, MAX_CASE_BYTES)?)
}
