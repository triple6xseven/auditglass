//! Offline npm dependency advisory matching using explicitly supplied OSV data.
//! Package/version and advisory IDs are local metadata, not exploitation,
//! runtime reachability, installation, or a completeness/security verdict.
use crate::{artifact, scope};
use semver::Version;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

mod database;
mod inventory;
mod osv;

pub const MAX_LOCK_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Package {
    pub name: String,
    pub version: Version,
    pub occurrences: usize,
    pub dev_only: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Inventory {
    pub records: usize,
    pub unknown: usize,
    pub packages: Vec<Package>,
}

#[derive(Clone, Debug)]
pub(super) struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub severity: Option<String>,
    pub withdrawn: bool,
    pub affected: Vec<Affected>,
}
#[derive(Clone, Debug)]
pub(super) struct Affected {
    pub name: String,
    pub versions: Vec<String>,
    pub ranges: Vec<SemverRange>,
    pub unsupported: bool,
}
#[derive(Clone, Debug)]
pub(super) struct SemverRange {
    pub events: Vec<Event>,
}
#[derive(Clone, Debug)]
pub(super) enum Event {
    Introduced(Option<Version>),
    Fixed(Version),
    LastAffected(Version),
    Limit(Option<Version>),
}
#[derive(Clone, Debug, Default)]
pub(super) struct Evaluation {
    pub affected: bool,
    pub unknown: bool,
    pub fixed: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DatabaseStats {
    pub files: usize,
    pub records: usize,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub package: String,
    pub version: String,
    pub occurrences: usize,
    pub dev_only: bool,
    pub advisory_id: String,
    pub aliases: Vec<String>,
    pub severity: Option<String>,
    /// Explicit OSV fixed endpoints of matching ranges; not a claim that a
    /// particular upgrade resolves every advisory or is compatible.
    pub fixed_in: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: u32,
    pub case_id: String,
    pub lock_records: usize,
    pub unknown_lock_records: usize,
    pub unique_packages: usize,
    pub database: DatabaseStats,
    pub invalid_advisories: usize,
    pub duplicate_advisories: usize,
    pub withdrawn_advisories: usize,
    pub relevant_advisories: usize,
    pub unsupported_checks: usize,
    pub matched_packages: usize,
    pub findings: Vec<Finding>,
    pub coverage_note: &'static str,
}

pub(super) fn valid_package(name: &str) -> bool {
    fn part(s: &str) -> bool {
        !s.is_empty()
            && !s.starts_with('.')
            && !s.starts_with('_')
            && s.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'-' | b'_' | b'.' | b'~')
            })
    }
    name.len() <= 214
        && if let Some(scoped) = name.strip_prefix('@') {
            scoped
                .split_once('/')
                .is_some_and(|(a, b)| part(a) && part(b))
        } else {
            part(name)
        }
}

/// Stream local database records once and index exact locked package names.
/// No external network or package installation.
pub fn audit(
    case_id: &str,
    lock_path: &Path,
    database_path: &Path,
) -> Result<Report, &'static str> {
    scope::validate_case_id(case_id)?;
    let lock = artifact::read_exact(lock_path, MAX_LOCK_BYTES)?;
    let inventory = inventory::parse(&lock)?;
    drop(lock);
    let mut index: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, p) in inventory.packages.iter().enumerate() {
        index.entry(&p.name).or_default().push(i);
    }
    let mut seen = BTreeMap::<String, (bool, bool, usize)>::new();
    let mut duplicates = BTreeSet::new();
    let mut checks = 0usize;
    let (mut invalid, mut duplicate, mut withdrawn, mut relevant, mut unsupported) =
        (0, 0, 0, 0, 0);
    let mut findings = BTreeMap::<(String, String, String), Finding>::new();
    let stats = database::visit(database_path, |v| {
        let advisory = match osv::parse(v) {
            Ok(a) => a,
            Err(_) => {
                invalid += 1;
                return Ok(());
            }
        };
        if let Some(&(was_withdrawn, was_relevant, was_unsupported)) = seen.get(&advisory.id) {
            duplicate += 1;
            if duplicates.insert(advisory.id.clone()) {
                withdrawn -= usize::from(was_withdrawn);
                relevant -= usize::from(was_relevant);
                unsupported -= was_unsupported;
            }
            return Ok(());
        }
        if advisory.withdrawn {
            withdrawn += 1;
            seen.insert(advisory.id, (true, false, 0));
            return Ok(());
        }
        let mut is_relevant = false;
        let mut advisory_unsupported = 0usize;
        for affected in &advisory.affected {
            let Some(packages) = index.get(affected.name.as_str()) else {
                continue;
            };
            is_relevant = true;
            for &i in packages {
                let p = &inventory.packages[i];
                checks += 1;
                if checks > 5_000_000 {
                    return Err("advisory comparison work limit exceeded");
                }
                let eval = osv::evaluate(affected, &p.version);
                advisory_unsupported += usize::from(eval.unknown);
                if eval.affected {
                    let key = (p.name.clone(), p.version.to_string(), advisory.id.clone());
                    let result = findings.entry(key).or_insert_with(|| Finding {
                        package: p.name.clone(),
                        version: p.version.to_string(),
                        occurrences: p.occurrences,
                        dev_only: p.dev_only,
                        advisory_id: advisory.id.clone(),
                        aliases: advisory.aliases.clone(),
                        severity: advisory.severity.clone(),
                        fixed_in: vec![],
                    });
                    result.fixed_in.extend(eval.fixed);
                    result.fixed_in.sort_unstable();
                    result.fixed_in.dedup();
                    if findings.len() > 100_000 {
                        return Err("advisory match result limit exceeded");
                    }
                }
            }
        }
        relevant += usize::from(is_relevant);
        unsupported += advisory_unsupported;
        seen.insert(advisory.id, (false, is_relevant, advisory_unsupported));
        Ok(())
    })?;
    // A duplicated advisory identity is ambiguous, not an authoritative
    // update. Drop its matches independent of input order and report count.
    findings.retain(|(_, _, id), _| !duplicates.contains(id));
    let matched = findings
        .values()
        .map(|f| (&f.package, &f.version))
        .collect::<BTreeSet<_>>()
        .len();
    Ok(Report {
        schema: 1,
        case_id: case_id.into(),
        lock_records: inventory.records,
        unknown_lock_records: inventory.unknown,
        unique_packages: inventory.packages.len(),
        database: stats,
        invalid_advisories: invalid,
        duplicate_advisories: duplicate,
        withdrawn_advisories: withdrawn,
        relevant_advisories: relevant,
        unsupported_checks: unsupported,
        matched_packages: matched,
        findings: findings.into_values().collect(),
        coverage_note: "Matches use supplied advisory metadata and locked npm versions only. Registry identity, actual installation, runtime reachability and database freshness are not verified; duplicate advisory IDs are excluded; no matches do not establish safety.",
    })
}
