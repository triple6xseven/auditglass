//! Offline npm and crates.io dependency advisory matching using supplied OSV data.
//! Package/version and advisory IDs are local metadata, not exploitation,
//! runtime reachability, installation, or a completeness/security verdict.
use crate::{artifact, scope};
use semver::Version;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

mod cargo_inventory;
mod database;
mod inventory;
mod osv;
mod retest;
pub use retest::{RetestReport, retest};

pub const MAX_LOCK_BYTES: usize = 16 * 1024 * 1024;
// Pair count alone cannot bound work when each range has thousands of events.
const MAX_EVALUATION_WORK: usize = 50_000_000;
// Bound cloned result strings and structural overhead before allocating rows.
const MAX_RESULT_BYTES: usize = 48 * 1024 * 1024;

fn charge_bounded(
    used: &mut usize,
    amount: usize,
    limit: usize,
    error: &'static str,
) -> Result<(), &'static str> {
    let next = used
        .checked_add(amount)
        .filter(|n| *n <= limit)
        .ok_or(error)?;
    *used = next;
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub enum Ecosystem {
    #[default]
    #[serde(rename = "npm")]
    Npm,
    #[serde(rename = "crates.io")]
    Cargo,
}

impl Ecosystem {
    pub fn from_cli(value: &str) -> Option<Self> {
        match value {
            "npm" => Some(Self::Npm),
            "cargo" => Some(Self::Cargo),
            _ => None,
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Cargo => "crates.io",
        }
    }

    pub fn is_npm(&self) -> bool {
        *self == Self::Npm
    }

    pub(super) fn valid_name(self, name: &str) -> bool {
        match self {
            Self::Npm => valid_package(name),
            Self::Cargo => {
                (1..=64).contains(&name.len())
                    && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            }
        }
    }

    // https://google.github.io/osv.dev/post-v1-query/
    // crates.io name equivalence follows the public OSV registry convention;
    // npm matching remains byte-for-byte unchanged.
    pub(super) fn lookup_key(self, name: &str) -> Cow<'_, str> {
        match self {
            Self::Npm => Cow::Borrowed(name),
            Self::Cargo => Cow::Owned(name.to_ascii_lowercase().replace('_', "-")),
        }
    }

    // Cargo's public registry does not distinguish published versions by
    // SemVer build metadata; npm exact enumerations retain build metadata.
    pub(super) fn version_key(self, version: &Version) -> String {
        match self {
            Self::Npm => version.to_string(),
            Self::Cargo => {
                let mut normalized = version.clone();
                normalized.build = semver::BuildMetadata::EMPTY;
                normalized.to_string()
            }
        }
    }
}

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
    pub informational: Option<&'static str>,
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
    pub dev_only: Option<bool>,
    pub advisory_id: String,
    pub aliases: Vec<String>,
    pub severity: Option<String>,
    /// Explicit allowlisted RustSec affected-level informational category.
    /// No classification is inferred if it is absent or conflicting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub informational: Option<&'static str>,
    /// Explicit OSV fixed endpoints of matching ranges; not a claim that a
    /// particular upgrade resolves every advisory or is compatible.
    pub fixed_in: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: u32,
    #[serde(skip_serializing_if = "Ecosystem::is_npm")]
    pub ecosystem: Ecosystem,
    /// Absent in legacy npm v1 output; Rust v2 reports selected ecosystem
    /// active unique records separately from records relevant to this lock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_ecosystem_advisories: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub informational_match_rows: Option<usize>,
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
    audit_for(Ecosystem::Npm, case_id, lock_path, database_path)
}

/// Explicit ecosystem selection. Never infer identity from a file name or
/// a package version; the selected lock format and OSV ecosystem must agree.
pub fn audit_for(
    ecosystem: Ecosystem,
    case_id: &str,
    lock_path: &Path,
    database_path: &Path,
) -> Result<Report, &'static str> {
    scan(ecosystem, case_id, lock_path, database_path, false).map(|scan| scan.report)
}

struct Scan {
    report: Report,
    lock_sha256: String,
    advisory_stream_sha256: String,
    selected_advisories: usize,
}

fn scan(
    ecosystem: Ecosystem,
    case_id: &str,
    lock_path: &Path,
    database_path: &Path,
    fingerprint_enabled: bool,
) -> Result<Scan, &'static str> {
    scope::validate_case_id(case_id)?;
    let lock = artifact::read_exact(lock_path, MAX_LOCK_BYTES)?;
    let lock_sha256 = if fingerprint_enabled {
        format!("{:x}", Sha256::digest(lock.as_bytes()))
    } else {
        String::new()
    };
    let inventory = match ecosystem {
        Ecosystem::Npm => inventory::parse(&lock)?,
        Ecosystem::Cargo => cargo_inventory::parse(&lock)?,
    };
    drop(lock);
    let mut index: BTreeMap<Cow<'_, str>, Vec<usize>> = BTreeMap::new();
    for (i, p) in inventory.packages.iter().enumerate() {
        index
            .entry(ecosystem.lookup_key(&p.name))
            .or_default()
            .push(i);
    }
    let mut seen = BTreeMap::<String, (bool, bool, usize, bool)>::new();
    let mut duplicates = BTreeSet::new();
    let mut checks = 0usize;
    let mut work = 0usize;
    let mut result_bytes = 0usize;
    let mut selected_advisories = 0usize;
    let (mut invalid, mut duplicate, mut withdrawn, mut relevant, mut unsupported) =
        (0, 0, 0, 0, 0);
    let mut findings = BTreeMap::<(String, String, String), Finding>::new();
    let visit = |v: &serde_json::Value| {
        // Count malformed rows independently from repeated identities. A
        // recognizable ID in an invalid record is still conflicting evidence.
        // Do not silently elect the one well-formed record as authoritative.
        let parsed = osv::parse_for(v, ecosystem);
        invalid += usize::from(parsed.is_err());
        let Some(id) = v.get("id").and_then(|value| osv::identifier(value).ok()) else {
            return Ok(());
        };
        if let Some(&(was_withdrawn, was_relevant, was_unsupported, was_selected)) = seen.get(id) {
            duplicate += 1;
            if duplicates.insert(id.to_owned()) {
                withdrawn -= usize::from(was_withdrawn);
                relevant -= usize::from(was_relevant);
                unsupported -= was_unsupported;
                selected_advisories -= usize::from(was_selected);
            }
            return Ok(());
        }
        let Ok(advisory) = parsed else {
            seen.insert(id.to_owned(), (false, false, 0, false));
            return Ok(());
        };
        if advisory.withdrawn {
            withdrawn += 1;
            seen.insert(advisory.id, (true, false, 0, false));
            return Ok(());
        }
        let selected = !advisory.affected.is_empty();
        selected_advisories += usize::from(selected);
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
                let event_work = affected
                    .ranges
                    .iter()
                    .map(|range| range.events.len() * 2)
                    .sum::<usize>();
                let lookup_work = (usize::BITS - affected.versions.len().leading_zeros()) as usize;
                charge_bounded(
                    &mut work,
                    1 + event_work + lookup_work,
                    MAX_EVALUATION_WORK,
                    "advisory comparison event work limit exceeded",
                )?;
                let eval = osv::evaluate_for(affected, &p.version, ecosystem);
                advisory_unsupported += usize::from(eval.unknown);
                if eval.affected {
                    let key = (p.name.clone(), p.version.to_string(), advisory.id.clone());
                    let fixed_bytes = eval.fixed.iter().map(|s| s.len() + 40).sum::<usize>();
                    let new_row_bytes = if findings.contains_key(&key) {
                        0
                    } else {
                        // Include conservative string/vector/JSON overhead and
                        // duplicate key storage before cloning the data.
                        512 + 2 * (p.name.len() + p.version.to_string().len() + advisory.id.len())
                            + advisory.aliases.iter().map(|s| s.len() + 40).sum::<usize>()
                    };
                    charge_bounded(
                        &mut result_bytes,
                        new_row_bytes + fixed_bytes,
                        MAX_RESULT_BYTES,
                        "advisory match result byte limit exceeded",
                    )?;
                    let result = findings.entry(key).or_insert_with(|| Finding {
                        package: p.name.clone(),
                        version: p.version.to_string(),
                        occurrences: p.occurrences,
                        dev_only: ecosystem.is_npm().then_some(p.dev_only),
                        advisory_id: advisory.id.clone(),
                        aliases: advisory.aliases.clone(),
                        severity: advisory.severity.clone(),
                        informational: affected.informational,
                        fixed_in: vec![],
                    });
                    if result.informational != affected.informational {
                        result.informational = None;
                    }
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
        seen.insert(
            advisory.id,
            (false, is_relevant, advisory_unsupported, selected),
        );
        Ok(())
    };
    let (stats, advisory_stream_sha256) =
        database::visit_fingerprinted(database_path, fingerprint_enabled, visit)?;
    // A duplicated advisory identity is ambiguous, not an authoritative
    // update. Drop its matches independent of input order and report count.
    findings.retain(|(_, _, id), _| !duplicates.contains(id));
    let matched = findings
        .values()
        .map(|f| (&f.package, &f.version))
        .collect::<BTreeSet<_>>()
        .len();
    let informational = findings
        .values()
        .filter(|row| row.informational.is_some())
        .count();
    let report = Report {
        schema: if ecosystem.is_npm() { 1 } else { 2 },
        ecosystem,
        selected_ecosystem_advisories: (!ecosystem.is_npm()).then_some(selected_advisories),
        informational_match_rows: (!ecosystem.is_npm()).then_some(informational),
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
        coverage_note: match ecosystem {
            Ecosystem::Npm => {
                "Matches use supplied advisory metadata and locked npm versions only. Registry identity, actual installation, runtime reachability and database freshness are not verified; repeated recognizable advisory IDs (including invalid records) are excluded; invalid and duplicate counts may overlap; no matches do not establish safety."
            }
            Ecosystem::Cargo => {
                "Matches use supplied crates.io advisory metadata and explicitly declared Cargo.lock registry versions. Public crate names follow OSV case and dash/underscore equivalence; build metadata does not distinguish registry versions. Source replacement, checksum contents, actual installation, features, dependency kind, runtime reachability and database freshness are not verified. Local, Git, other registry and ambiguous identities remain unknown; repeated recognizable advisory IDs (including invalid records) are excluded; invalid and duplicate counts may overlap. Explicit informational RustSec categories are reported separately; absent/conflicting categories are unclassified, not confirmed vulnerabilities. Zero selected-ecosystem records means missing coverage; no matches do not establish safety."
            }
        },
    };
    Ok(Scan {
        report,
        lock_sha256,
        advisory_stream_sha256,
        selected_advisories,
    })
}

#[cfg(test)]
mod resource_budget_tests {
    use super::*;
    #[test]
    fn malformed_duplicates_are_ambiguous_in_both_ecosystems() {
        use serde_json::json;
        use std::{fs, path::PathBuf};

        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let dir = Fixture(
            std::env::temp_dir().join(format!("auditglass-duplicate-id-{}", std::process::id())),
        );
        fs::create_dir(&dir.0).unwrap();
        let lock = dir.0.join("lock");
        let db = dir.0.join("osv.json");
        for ecosystem in [Ecosystem::Npm, Ecosystem::Cargo] {
            match ecosystem {
                Ecosystem::Npm => fs::write(
                    &lock,
                    json!({
                        "lockfileVersion": 3,
                        "packages": {
                            "": {},
                            "node_modules/fixture": {
                                "version": "1.0.0",
                                "resolved": "https://registry.npmjs.org/fixture/-/fixture-1.0.0.tgz"
                            }
                        }
                    })
                    .to_string(),
                )
                .unwrap(),
                Ecosystem::Cargo => fs::write(
                    &lock,
                    "version = 4\n[[package]]\nname = \"fixture\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
                )
                .unwrap(),
            }
            let valid = json!({
                "id": "ADVISORY-FIXTURE",
                "affected": [{
                    "package": {"ecosystem": ecosystem.display_name(), "name": "fixture"},
                    "versions": ["1.0.0"]
                }]
            });
            let malformed = json!({"id": "ADVISORY-FIXTURE", "affected": 42});
            let mut unrelated = malformed.clone();
            unrelated["id"] = json!("ADVISORY-OTHER");
            let run = |records: &[serde_json::Value]| {
                fs::write(&db, serde_json::to_vec(records).unwrap()).unwrap();
                scan(ecosystem, "duplicate-test", &lock, &db, true).unwrap()
            };

            let control = run(&[valid.clone(), unrelated]);
            assert_eq!(control.report.findings.len(), 1);
            assert_eq!(control.report.invalid_advisories, 1);
            assert_eq!(control.report.duplicate_advisories, 0);
            assert_eq!(control.selected_advisories, 1);

            let first = run(&[valid.clone(), malformed.clone()]);
            let reversed = run(&[malformed.clone(), valid.clone()]);
            assert_eq!(first.report, reversed.report);
            assert!(first.report.findings.is_empty());
            assert_eq!(first.report.invalid_advisories, 1);
            assert_eq!(first.report.duplicate_advisories, 1);
            assert_eq!(first.report.relevant_advisories, 0);
            assert_eq!(first.selected_advisories, 0);
            assert_ne!(
                first.advisory_stream_sha256,
                reversed.advisory_stream_sha256
            );

            let triple = run(&[valid.clone(), malformed.clone(), valid]);
            assert_eq!(triple.report.invalid_advisories, 1);
            assert_eq!(triple.report.duplicate_advisories, 2);
            assert!(triple.report.findings.is_empty());

            let invalid_only = run(&[malformed.clone(), malformed]);
            assert_eq!(invalid_only.report.invalid_advisories, 2);
            assert_eq!(invalid_only.report.duplicate_advisories, 1);
            assert_eq!(invalid_only.selected_advisories, 0);
        }
    }

    #[test]
    fn event_work_and_projected_results_fail_closed_before_allocation() {
        let mut work = MAX_EVALUATION_WORK - 1;
        assert!(charge_bounded(&mut work, 1, MAX_EVALUATION_WORK, "limit").is_ok());
        assert_eq!(work, MAX_EVALUATION_WORK);
        assert!(charge_bounded(&mut work, 2, MAX_EVALUATION_WORK, "limit").is_err());
        assert_eq!(work, MAX_EVALUATION_WORK);
        let mut bytes = MAX_RESULT_BYTES - 64;
        assert!(charge_bounded(&mut bytes, 65, MAX_RESULT_BYTES, "limit").is_err());
        assert_eq!(bytes, MAX_RESULT_BYTES - 64);
        assert!(charge_bounded(&mut bytes, usize::MAX, MAX_RESULT_BYTES, "limit").is_err());
    }
}
