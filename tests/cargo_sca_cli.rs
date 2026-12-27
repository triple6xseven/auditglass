//! Offline Cargo.lock SCA regression; all package/advisory identities below
//! are fictional. No registry queries, dependency installation or code execution.
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
const SRC: &str = "registry+https://github.com/rust-lang/crates.io-index";

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "auditglass-cargo-sca-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn put(&self, name: &str, data: impl AsRef<[u8]>) {
        fs::write(self.0.join(name), data).unwrap();
    }
    fn audit(&self, ecosystem: &str) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_auditglass"))
            .args([
                "sca",
                "--case",
                "case-lab",
                "--ecosystem",
                ecosystem,
                "--lock",
                "Cargo.lock",
                "--osv",
                "osv.json",
            ])
            .current_dir(&self.0)
            .output()
            .unwrap()
    }
    fn result(&self) -> Value {
        let result = self.audit("cargo");
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!String::from_utf8_lossy(&result.stdout).contains("PRIVATE"));
        serde_json::from_slice(&result.stdout).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn lock(version: &str) -> String {
    format!(
        r#"version = 4
[[package]]
name = "Example_Crate"
version = "{version}"
source = "{SRC}"
checksum = "{}"
[[package]]
name = "local-private"
version = "1.0.0"
[[package]]
name = "example-crate"
version = "1.0.0"
source = "git+https://example.invalid/PRIVATE-CANARY"
[[package]]
name = "other-registry"
version = "1.0.0"
source = "registry+https://example.invalid/PRIVATE-CANARY"
"#,
        "a".repeat(64)
    )
}
fn advisory(id: &str, ecosystem: &str, ty: &str) -> Value {
    json!({
        "id": id, "modified": "2026-01-01T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": ecosystem, "name": "example-crate"},
            "ranges": [{"type": ty, "events": [{"introduced":"1.0.0"},{"fixed":"1.2.0"}]}],
            "database_specific": {"PRIVATE": "never retained"}
        }]
    })
}

#[test]
fn cargo_matches_ecosystem_and_known_range_then_rechecks_fixed_version() {
    let dir = Fixture::new();
    dir.put("Cargo.lock", lock("1.1.0+build"));
    dir.put("osv.json", serde_json::to_vec(&json!([
        advisory("ADVISORY-CARGO", "crates.io", "SEMVER"),
        advisory("ADVISORY-ECOSYSTEM", "crates.io", "ECOSYSTEM"),
        advisory("ADVISORY-NPM", "npm", "SEMVER"),
        {"id":"ADVISORY-EXACT","affected":[{"package":{"ecosystem":"crates.io","name":"EXAMPLE_CRATE"},
           "versions":["1.1.0"]}]},
        {"id":"ADVISORY-UNKNOWN","affected":[{"package":{"ecosystem":"crates.io","name":"example-crate"},
           "ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]}]},
    ])).unwrap());
    let before = dir.result();
    assert_eq!(before["schema"], 2);
    assert_eq!(before["ecosystem"], "crates.io");
    assert_eq!(before["selected_ecosystem_advisories"], 4);
    assert_eq!(before["lock_records"], 4);
    assert_eq!(before["unknown_lock_records"], 3);
    assert_eq!(before["unique_packages"], 1);
    assert_eq!(before["matched_packages"], 1);
    assert_eq!(before["unsupported_checks"], 1);
    let rows = before["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|row| row["package"] == "Example_Crate"
        && row["version"] == "1.1.0+build"
        && row["dev_only"].is_null()
        && row["advisory_id"] != "ADVISORY-NPM"));

    // Identical local dataset, only the registered locked version changes.
    // These are candidate advisory matches, not a proof of runtime safety.
    dir.put("Before.lock", lock("1.1.0+build"));
    dir.put("Cargo.lock", lock("1.2.0"));
    let after = dir.result();
    assert_eq!(after["matched_packages"], 0);
    assert!(after["findings"].as_array().unwrap().is_empty());
    assert_eq!(
        after["selected_ecosystem_advisories"],
        before["selected_ecosystem_advisories"]
    );
    assert_eq!(
        after["unknown_lock_records"],
        before["unknown_lock_records"]
    );
    assert_eq!(after["unsupported_checks"], 1);
    let paired = Command::new(env!("CARGO_BIN_EXE_auditglass"))
        .args([
            "sca-retest",
            "--case",
            "case-lab",
            "--ecosystem",
            "cargo",
            "--before",
            "Before.lock",
            "--after",
            "Cargo.lock",
            "--osv",
            "osv.json",
        ])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(paired.status.success());
    let pair: Value = serde_json::from_slice(&paired.stdout).unwrap();
    assert_eq!(pair["before"], before);
    assert_eq!(pair["after"], after);
    assert_eq!(pair["not_observed_after"], 3);
    assert_eq!(pair["added_matches"], 0);
    assert_eq!(pair["selected_ecosystem_data_present"], true);
    assert_eq!(pair["selected_ecosystem_advisories"], 4);
}

#[test]
fn withdrawal_duplicate_and_wrong_ecosystem_do_not_create_false_match() {
    let dir = Fixture::new();
    dir.put("Cargo.lock", lock("1.1.0"));
    let active = advisory("ADVISORY-DUP", "crates.io", "SEMVER");
    let withdrawn = json!({"id":"ADVISORY-DUP","modified":"2026-02-01T00:00:00Z",
        "withdrawn":"2026-02-01T00:00:00Z"});
    let wrong = advisory("ADVISORY-NPM", "npm", "SEMVER");
    for dataset in [
        vec![active.clone(), withdrawn.clone(), wrong.clone()],
        vec![withdrawn.clone(), active.clone(), wrong.clone()],
    ] {
        dir.put("osv.json", serde_json::to_vec(&dataset).unwrap());
        let report = dir.result();
        assert_eq!(report["duplicate_advisories"], 1);
        assert_eq!(report["selected_ecosystem_advisories"], 0);
        assert_eq!(report["matched_packages"], 0);
        assert!(report["findings"].as_array().unwrap().is_empty());
    }
    dir.put("osv.json", serde_json::to_vec(&wrong).unwrap());
    let report = dir.result();
    assert_eq!(report["selected_ecosystem_advisories"], 0);
    assert_eq!(report["matched_packages"], 0);
}

#[test]
fn rustsec_informational_class_is_distinct_from_unclassified_advisory() {
    let dir = Fixture::new();
    dir.put("Cargo.lock", lock("1.1.0"));
    let mut informational = advisory("ADVISORY-INFO", "crates.io", "SEMVER");
    informational["affected"][0]["database_specific"]["informational"] = json!("unmaintained");
    let mut conflicting = advisory("ADVISORY-CONFLICT", "crates.io", "SEMVER");
    let mut alternate = conflicting["affected"][0].clone();
    alternate["database_specific"]["informational"] = json!("notice");
    conflicting["affected"]
        .as_array_mut()
        .unwrap()
        .push(alternate);
    dir.put(
        "osv.json",
        serde_json::to_vec(&json!([informational, conflicting])).unwrap(),
    );
    let report = dir.result();
    assert_eq!(report["informational_match_rows"], 1);
    let rows = report["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["advisory_id"], "ADVISORY-CONFLICT");
    assert!(rows[0].get("informational").is_none());
    assert_eq!(rows[1]["informational"], "unmaintained");
    assert!(rows[1]["severity"].is_null());
}

#[test]
fn malformed_lock_and_wrong_parser_cannot_emit_partial_report() {
    let dir = Fixture::new();
    dir.put(
        "osv.json",
        serde_json::to_vec(&advisory("ADVISORY-CARGO", "crates.io", "SEMVER")).unwrap(),
    );
    dir.put(
        "Cargo.lock",
        "version = 4\n[[package]]\nname = \"PRIVATE\"\nname = \"duplicate\"",
    );
    let result = dir.audit("cargo");
    assert!(!result.status.success() && result.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("PRIVATE"));
    dir.put("Cargo.lock", lock("1.1.0"));
    for ecosystem in ["npm", "invalid"] {
        let result = dir.audit(ecosystem);
        assert!(!result.status.success() && result.stdout.is_empty());
    }
}
