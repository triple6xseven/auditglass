//! Incremental offline review of explicitly selected files. Reuse an operator-
//! supplied previous run only if case, slot identity, format, route, engine
//! version and exact input bytes match. No implicit cache, network, execution or
//! hidden file access. A cache is not proof of authenticity of prior results.
use crate::{
    artifact,
    bundle::{self, Bundle, Kind, MAX_SLOTS, MapSnapshot, Slot},
    config, imports, scope, source_review,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

pub const ENGINE: &str = env!("CARGO_PKG_VERSION");
pub const ANALYZER_REVISION: &str = env!("AUDITGLASS_ANALYZER_REVISION");
pub const MAX_RUN_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Input {
    pub id: String,
    pub kind: Kind,
    pub format: String,
    pub route: Option<String>,
    pub file: PathBuf,
}
#[derive(Clone, Debug, Default)]
pub struct Paths {
    pub map: Option<PathBuf>,
    pub prior: Option<PathBuf>,
    pub inputs: Vec<Input>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Analyzed,
    Reused,
    Unreadable,
    Rejected,
}
impl State {
    pub fn name(self) -> &'static str {
        match self {
            Self::Analyzed => "analyzed",
            Self::Reused => "reused",
            Self::Unreadable => "unreadable",
            Self::Rejected => "rejected",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    pub bytes: usize,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: String,
    pub kind: Kind,
    pub format: String,
    pub route: Option<String>,
    pub state: State,
    pub fingerprint: Option<Fingerprint>,
    pub result: Option<Slot>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema: u32,
    pub engine: String,
    pub analyzer_revision: String,
    pub case_id: String,
    pub map: Option<MapSnapshot>,
    pub entries: Vec<Entry>,
    pub analyzed: usize,
    pub reused: usize,
    pub failed: usize,
}

#[derive(Clone, Copy)]
enum Analyzer {
    Source(source_review::Language),
    Config(config::Format),
}
impl Analyzer {
    fn select(kind: Kind, format: &str) -> Result<Self, &'static str> {
        match kind {
            Kind::Source => source_review::Language::ALL
                .into_iter()
                .find(|f| f.name() == format)
                .map(Self::Source),
            Kind::Config => config::Format::ALL
                .into_iter()
                .find(|f| f.name() == format)
                .map(Self::Config),
        }
        .ok_or("unsupported review format")
    }
    fn max_bytes(self) -> usize {
        match self {
            Self::Source(_) => source_review::MAX_SOURCE_BYTES,
            Self::Config(_) => config::MAX_CONFIG_BYTES,
        }
    }
    fn analyze(self, input: &str) -> Result<serde_json::Value, &'static str> {
        match self {
            Self::Source(language) => serde_json::to_value(source_review::review(language, input)?),
            Self::Config(format) => serde_json::to_value(config::parse(format, input)?),
        }
        .map_err(|_| "cannot encode normalized result")
    }
}

fn route_matches(route: Option<&str>, map: Option<&MapSnapshot>) -> bool {
    route.is_none_or(|route| {
        scope::export_route_allowed(route)
            && map.is_some_and(|m| m.summary.routes.iter().any(|r| r.route == route))
    })
}
fn valid_engine(engine: &str) -> bool {
    engine.len() <= 32
        && engine.split('.').count() == 3
        && engine
            .split('.')
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

fn validate(report: &Report) -> Result<(), &'static str> {
    if report.schema != 1
        || !valid_engine(&report.engine)
        || !bundle::valid_digest(&report.analyzer_revision)
    {
        return Err("unsupported review run schema or engine identity");
    }
    scope::validate_case_id(&report.case_id)?;
    if !(1..=MAX_SLOTS).contains(&report.entries.len()) {
        return Err("invalid review run entry count");
    }
    if let Some(map) = &report.map {
        bundle::validate_map(map)?;
    }
    let (mut analyzed, mut reused, mut failed) = (0, 0, 0);
    let mut previous: Option<&str> = None;
    for entry in &report.entries {
        scope::validate_case_id(&entry.id)?;
        if previous.is_some_and(|last| last >= entry.id.as_str()) {
            return Err("review run entry IDs must be sorted and unique");
        }
        previous = Some(&entry.id);
        let analyzer = Analyzer::select(entry.kind, &entry.format)?;
        if !route_matches(entry.route.as_deref(), report.map.as_ref()) {
            return Err("associated route is not among the supplied map exports");
        }
        if let Some(fp) = &entry.fingerprint
            && (!bundle::valid_digest(&fp.sha256) || fp.bytes > analyzer.max_bytes())
        {
            return Err("invalid input fingerprint");
        }
        match entry.state {
            State::Analyzed | State::Reused => {
                let result = entry
                    .result
                    .as_ref()
                    .ok_or("completed entry lacks result")?;
                if entry.fingerprint.is_none()
                    || result.id != entry.id
                    || result.kind != entry.kind
                    || result.route != entry.route
                    || result.summary.format != entry.format
                    || (entry.state == State::Reused && !result.summary.parse_complete)
                {
                    return Err("completed entry metadata mismatch");
                }
                bundle::validate_slot(result, report.map.as_ref())?;
                if entry.state == State::Analyzed {
                    analyzed += 1;
                } else {
                    reused += 1;
                }
            }
            State::Unreadable | State::Rejected => {
                if entry.result.is_some()
                    || (entry.state == State::Unreadable && entry.fingerprint.is_some())
                    || (entry.state == State::Rejected && entry.fingerprint.is_none())
                {
                    return Err("failed entry has inconsistent metadata");
                }
                failed += 1;
            }
        }
    }
    if (analyzed, reused, failed) != (report.analyzed, report.reused, report.failed) {
        return Err("review run totals are inconsistent");
    }
    Ok(())
}

pub fn parse(input: &str) -> Result<Report, &'static str> {
    let v = imports::strict_value(input, MAX_RUN_BYTES)?;
    let report: Report = serde_json::from_value(v).map_err(|_| "invalid review run shape")?;
    validate(&report)?;
    Ok(report)
}
pub fn read_report(path: &Path) -> Result<Report, &'static str> {
    parse(&artifact::read_exact(path, MAX_RUN_BYTES)?)
}

fn eligible(current: &Entry, prior: &Entry) -> bool {
    current.id == prior.id
        && current.kind == prior.kind
        && current.format == prior.format
        && current.route == prior.route
        && current.fingerprint.is_some()
        && prior.fingerprint == current.fingerprint
        && prior
            .result
            .as_ref()
            .is_some_and(|r| r.summary.parse_complete)
}

/// Read each explicit input once. Successful reused entries never call a
/// parser; failures do not reuse stale success. Review version changes miss
/// the cache even when input bytes are identical.
pub fn run(case_id: &str, paths: &Paths) -> Result<Report, &'static str> {
    scope::validate_case_id(case_id)?;
    if !(1..=MAX_SLOTS).contains(&paths.inputs.len()) {
        return Err("select one to 32 review inputs");
    }
    let mut ids = BTreeSet::new();
    for input in &paths.inputs {
        scope::validate_case_id(&input.id)?;
        if !ids.insert(&input.id) {
            return Err("duplicate review input id");
        }
        Analyzer::select(input.kind, &input.format)?;
        if input
            .route
            .as_ref()
            .is_some_and(|r| !scope::export_route_allowed(r))
        {
            return Err("invalid associated route");
        }
    }
    let map = paths.map.as_deref().map(bundle::load_map).transpose()?;
    for input in &paths.inputs {
        if !route_matches(input.route.as_deref(), map.as_ref()) {
            return Err("associated route is not among the supplied map exports");
        }
    }
    let prior = paths.prior.as_deref().map(read_report).transpose()?;
    if prior.as_ref().is_some_and(|p| p.case_id != case_id) {
        return Err("previous review run belongs to another case");
    }
    let cache: BTreeMap<_, _> = prior
        .as_ref()
        .filter(|p| p.engine == ENGINE && p.analyzer_revision == ANALYZER_REVISION)
        .map(|p| p.entries.iter().map(|e| (e.id.as_str(), e)).collect())
        .unwrap_or_default();
    let mut ordered: Vec<_> = paths.inputs.iter().collect();
    ordered.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    let (mut analyzed, mut reused, mut failed) = (0, 0, 0);
    let mut entries = Vec::with_capacity(ordered.len());
    for input in ordered {
        let analyzer = Analyzer::select(input.kind, &input.format)?;
        let mut entry = Entry {
            id: input.id.clone(),
            kind: input.kind,
            format: input.format.clone(),
            route: input.route.clone(),
            state: State::Unreadable,
            fingerprint: None,
            result: None,
        };
        if let Ok(text) = artifact::read_exact(&input.file, analyzer.max_bytes()) {
            entry.fingerprint = Some(Fingerprint {
                bytes: text.len(),
                sha256: format!("{:x}", Sha256::digest(text.as_bytes())),
            });
            if let Some(old) = cache
                .get(entry.id.as_str())
                .filter(|old| eligible(&entry, old))
            {
                entry.state = State::Reused;
                entry.result = old.result.clone();
                reused += 1;
            } else if let Ok(value) = analyzer.analyze(&text)
                && let Ok(result) = bundle::slot_from_value(
                    entry.id.clone(),
                    entry.kind,
                    entry.route.clone(),
                    &value,
                )
            {
                entry.state = State::Analyzed;
                entry.result = Some(result);
                analyzed += 1;
            } else {
                entry.state = State::Rejected;
                failed += 1;
            }
        } else {
            failed += 1;
        }
        entries.push(entry);
    }
    let report = Report {
        schema: 1,
        engine: ENGINE.into(),
        analyzer_revision: ANALYZER_REVISION.into(),
        case_id: case_id.into(),
        map,
        entries,
        analyzed,
        reused,
        failed,
    };
    validate(&report)?;
    Ok(report)
}

/// Partial review runs must be inspected as runs. They cannot silently become
/// a successful-looking bundle by omission of failed slots.
pub fn to_bundle(report: &Report) -> Result<Bundle, &'static str> {
    validate(report)?;
    if report.failed != 0 {
        return Err("review run contains failed entries; bundle not emitted");
    }
    let slots = report
        .entries
        .iter()
        .map(|e| e.result.clone().ok_or("missing review result"))
        .collect::<Result<Vec<_>, _>>()?;
    let bundle = Bundle {
        schema: 1,
        case_id: report.case_id.clone(),
        map: report.map.clone(),
        slots,
    };
    bundle::validate(&bundle)?;
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn entry() -> Entry {
        Entry {
            id: "one".into(),
            kind: Kind::Source,
            format: "python".into(),
            route: None,
            state: State::Analyzed,
            fingerprint: Some(Fingerprint {
                bytes: 3,
                sha256: "a".repeat(64),
            }),
            result: Some(Slot {
                id: "one".into(),
                kind: Kind::Source,
                route: None,
                result_sha256: "b".repeat(64),
                summary: bundle::Summary {
                    format: "python".into(),
                    inspected: 0,
                    unknown: 0,
                    parse_complete: true,
                    counts: vec![],
                },
            }),
        }
    }

    #[test]
    fn exact_key_requires_every_identity_and_complete_prior() {
        let current = entry();
        assert!(eligible(&current, &current));
        for change in 0..6 {
            let mut other = current.clone();
            match change {
                0 => other.id = "two".into(),
                1 => other.kind = Kind::Config,
                2 => other.format = "php".into(),
                3 => other.route = Some("/other".into()),
                4 => other.fingerprint.as_mut().unwrap().sha256 = "c".repeat(64),
                _ => other.result.as_mut().unwrap().summary.parse_complete = false,
            }
            assert!(!eligible(&current, &other));
        }
    }

    #[test]
    fn failed_slots_cannot_be_exported_as_success_bundle() {
        let mut failed = entry();
        failed.state = State::Unreadable;
        failed.fingerprint = None;
        failed.result = None;
        let mut report = Report {
            schema: 1,
            engine: ENGINE.into(),
            analyzer_revision: ANALYZER_REVISION.into(),
            case_id: "case".into(),
            map: None,
            entries: vec![failed],
            analyzed: 0,
            reused: 0,
            failed: 1,
        };
        assert!(validate(&report).is_ok());
        assert!(to_bundle(&report).is_err());
        report.failed = 0;
        assert!(validate(&report).is_err());
    }
}
