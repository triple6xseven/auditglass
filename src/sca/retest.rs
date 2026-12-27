//! Paired local dependency evidence under an identical admitted OSV stream.
//! Match disappearance is an observation, never runtime remediation proof.
use super::{Ecosystem, Report, Scan, scan};
use serde::Serialize;
use std::{collections::BTreeMap, path::Path};

#[derive(Debug, Serialize)]
pub struct RetestReport {
    pub schema: u32,
    pub ecosystem: Ecosystem,
    pub case_id: String,
    pub before_lock_sha256: String,
    pub after_lock_sha256: String,
    pub advisory_stream_sha256: String,
    pub selected_ecosystem_advisories: usize,
    pub selected_ecosystem_data_present: bool,
    pub lock_bytes_changed: bool,
    pub added_matches: usize,
    pub not_observed_after: usize,
    pub retained_matches: usize,
    pub retained_metadata_changed: usize,
    pub before: Report,
    pub after: Report,
    pub coverage_note: &'static str,
}

fn combine(before: Scan, after: Scan) -> Result<RetestReport, &'static str> {
    if before.advisory_stream_sha256 != after.advisory_stream_sha256
        || before.report.database != after.report.database
        || before.selected_advisories != after.selected_advisories
    {
        return Err("advisory input changed between retest passes; no comparison produced");
    }
    let old = &before.report;
    let new = &after.report;
    // Keep exact displayed lock identity. A changed version is a different
    // observed match; even a spelling change is not asserted as remediation.
    let mut previous = BTreeMap::new();
    for row in &old.findings {
        previous.insert((&row.package, &row.version, &row.advisory_id), row);
    }
    let mut retained = 0;
    let mut retained_changed = 0;
    for row in &new.findings {
        if let Some(old) = previous.get(&(&row.package, &row.version, &row.advisory_id)) {
            retained += 1;
            retained_changed += usize::from(*old != row);
        }
    }
    Ok(RetestReport {
        schema: 1,
        ecosystem: old.ecosystem,
        case_id: old.case_id.clone(),
        lock_bytes_changed: before.lock_sha256 != after.lock_sha256,
        before_lock_sha256: before.lock_sha256,
        after_lock_sha256: after.lock_sha256,
        advisory_stream_sha256: before.advisory_stream_sha256,
        selected_ecosystem_advisories: before.selected_advisories,
        selected_ecosystem_data_present: before.selected_advisories > 0,
        added_matches: new.findings.len() - retained,
        not_observed_after: old.findings.len() - retained,
        retained_matches: retained,
        retained_metadata_changed: retained_changed,
        before: before.report,
        after: after.report,
        coverage_note: "Both lockfiles were evaluated against identical length-framed admitted JSON bytes in order, not necessarily an identical archive container. Match changes describe supplied lock inventory only. Unknown records, unsupported checks and incomplete or absent advisory coverage remain unresolved; no installation, runtime reachability, database freshness or remediation is established.",
    })
}

/// No snapshot is loaded wholly into memory. Two bounded streams are evaluated
/// separately; the comparison is emitted only if their admitted-byte receipts
/// agree. A changing input fails closed rather than attributing a feed edit to
/// a lock edit. As with other readers, select trusted local files.
pub fn retest(
    ecosystem: Ecosystem,
    case_id: &str,
    before_lock: &Path,
    after_lock: &Path,
    database: &Path,
) -> Result<RetestReport, &'static str> {
    let before = scan(ecosystem, case_id, before_lock, database, true)?;
    let after = scan(ecosystem, case_id, after_lock, database, true)?;
    combine(before, after)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn lock(version: &str) -> String {
        json!({
            "lockfileVersion":3,
            "packages":{
              "": {"name":"demo","version":"0.0.0"},
              "node_modules/example": {"version":version,"resolved":format!("https://registry.npmjs.org/example/-/example-{version}.tgz")},
              "node_modules/local": {"version":"1.0.0","resolved":"file:../local"}
            }
        })
        .to_string()
    }

    fn advisory(ecosystem: &str, fixed: &str) -> String {
        json!({
            "id": "ADVISORY-DEMO",
            "modified": "2026-01-01T00:00:00Z",
            "affected": [{
                "package": {"ecosystem": ecosystem, "name": "example"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": fixed}]}]
            }]
        })
        .to_string()
    }

    #[test]
    fn fixed_snapshot_retest_and_feed_change_counterexample() {
        let dir = std::env::temp_dir().join(format!(
            "auditglass-retest-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let before = dir.join("before.json");
        let after = dir.join("after.json");
        let db = dir.join("osv.json");
        fs::write(&before, lock("1.2.3")).unwrap();
        fs::write(&after, lock("1.2.4")).unwrap();
        let rev_a = advisory("npm", "1.2.4");
        let rev_b = advisory("npm", "1.2.3");
        assert_eq!(rev_a.len(), rev_b.len());
        fs::write(&db, &rev_a).unwrap();
        let first = retest(Ecosystem::Npm, "case-lab", &before, &after, &db).unwrap();
        assert_eq!(first.not_observed_after, 1);
        assert_eq!(first.added_matches, 0);
        assert!(first.selected_ecosystem_data_present);
        assert!(first.lock_bytes_changed);
        assert_eq!(
            first.before.unknown_lock_records,
            first.after.unknown_lock_records
        );
        assert!(first.before.unknown_lock_records > 0);
        let old = scan(Ecosystem::Npm, "case-lab", &before, &db, true).unwrap();
        fs::write(&db, &rev_b).unwrap();
        let revised = scan(Ecosystem::Npm, "case-lab", &before, &db, true).unwrap();
        assert_eq!(old.report.database, revised.report.database);
        assert_eq!(old.lock_sha256, revised.lock_sha256);
        assert_eq!(old.report.findings.len(), 1);
        assert!(revised.report.findings.is_empty());
        assert!(combine(old, revised).is_err());
        let second = retest(Ecosystem::Npm, "case-lab", &before, &after, &db).unwrap();
        assert_ne!(first.advisory_stream_sha256, second.advisory_stream_sha256);
        assert_eq!(second.not_observed_after, 0);
        fs::write(&db, advisory("crates.io", "1.2.4")).unwrap();
        let wrong = retest(Ecosystem::Npm, "case-lab", &before, &after, &db).unwrap();
        assert!(!wrong.selected_ecosystem_data_present);
        assert_eq!(wrong.selected_ecosystem_advisories, 0);
        fs::remove_dir_all(dir).unwrap();
    }
}
