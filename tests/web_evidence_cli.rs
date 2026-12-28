//! Offline packaged CLI evidence consolidation; no network interactions.
use serde_json::Value;
use std::{
    env, fs, io,
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
const CAPTURE: &str = "Content-Type: application/json\nSet-Cookie: PRIVATE_NAME=PRIVATE_VALUE\n\n";
const LIMITED: &str = "Content-Type: unknown\n\n";

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        loop {
            let path = env::temp_dir().join(format!(
                "auditglass-web-evidence-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create test directory: {e}"),
            }
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_auditglass"))
            .args(["web-evidence", "--case", "CASE"])
            .args(args)
            .current_dir(&self.0)
            .stdin(Stdio::null())
            .output()
            .expect("start auditglass")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn report_preserves_capture_coverage_and_never_exposes_raw_content() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("PRIVATE_FILE.txt"), CAPTURE).unwrap();
    fs::write(fixture.0.join("limited.txt"), LIMITED).unwrap();
    let result = fixture.run(&[
        "--capture",
        "B",
        "PRIVATE_FILE.txt",
        "--missing",
        "D",
        "--capture",
        "A",
        "PRIVATE_FILE.txt",
        "--capture",
        "C",
        "limited.txt",
    ]);
    assert!(result.status.success());
    assert!(!String::from_utf8_lossy(&result.stdout).contains("PRIVATE"));
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["reviewed_captures"], 2);
    assert_eq!(report["limited_captures"], 1);
    assert_eq!(report["missing_captures"], 1);
    assert_eq!(report["captures"][3]["status"], "not_supplied");
    let groups = report["observations"].as_array().unwrap();
    let cookie = groups.iter().find(|r| r["id"] == "cookie.secure").unwrap();
    assert_eq!(cookie["captures"], serde_json::json!(["A", "B"]));
    let reordered = fixture.run(&[
        "--missing",
        "D",
        "--capture",
        "C",
        "limited.txt",
        "--capture",
        "A",
        "PRIVATE_FILE.txt",
        "--capture",
        "B",
        "PRIVATE_FILE.txt",
    ]);
    assert_eq!(result.stdout, reordered.stdout);
}

#[test]
fn malformed_and_duplicate_inputs_do_not_create_partial_output() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("bad.txt"), "PRIVATE_MALFORMED").unwrap();
    let result = fixture.run(&["--capture", "A", "bad.txt", "--output", "report.json"]);
    assert!(!result.status.success());
    assert!(!fixture.0.join("report.json").exists());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("PRIVATE"));
    let result = fixture.run(&["--missing", "A", "--missing", "A"]);
    assert!(!result.status.success());
    let result = fixture.run(&["--missing", "A", "--output", "report.json"]);
    assert!(result.status.success());
    let prior = fs::read(fixture.0.join("report.json")).unwrap();
    let result = fixture.run(&["--missing", "B", "--output", "report.json"]);
    assert!(!result.status.success());
    assert_eq!(prior, fs::read(fixture.0.join("report.json")).unwrap());
}

#[test]
fn response_status_provenance_is_explicit_and_never_guesses_200() {
    let fixture = Fixture::new();
    fs::write(
        fixture.0.join("raw.txt"),
        "HTTP/1.1 403 REASON_CANARY\nContent-Type: application/json\n\n",
    )
    .unwrap();
    fs::write(fixture.0.join("statusless.txt"), CAPTURE).unwrap();
    let original = serde_json::json!({"schema":1,"kind":"auditglass-header-projection","status":401,"limited":false,"edited":false,"fields":[]});
    fs::write(fixture.0.join("projection.json"), original.to_string()).unwrap();
    let mut edited = original;
    edited["limited"] = serde_json::json!(true);
    fs::write(fixture.0.join("limited.json"), edited.to_string()).unwrap();
    let result = fixture.run(&[
        "--capture",
        "A",
        "raw.txt",
        "--capture",
        "B",
        "statusless.txt",
        "--capture",
        "C",
        "projection.json",
        "--capture",
        "D",
        "limited.json",
        "--missing",
        "E",
    ]);
    assert!(result.status.success());
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["schema"], 2);
    let captures = report["captures"].as_array().unwrap();
    let expected = [
        (serde_json::json!(403), "raw_status_line"),
        (Value::Null, "not_recorded"),
        (serde_json::json!(401), "projection_claim"),
        (Value::Null, "limited_projection"),
        (Value::Null, "not_supplied"),
    ];
    for (capture, (status, source)) in captures.iter().zip(expected) {
        assert_eq!(capture["http_status"], status);
        assert_eq!(capture["http_status_source"], source);
    }
    assert!(!String::from_utf8_lossy(&result.stdout).contains("REASON_CANARY"));
}

#[test]
fn paired_cli_keeps_capture_identity_and_does_not_claim_a_fix() {
    let fixture = Fixture::new();
    fs::write(
        fixture.0.join("html.txt"),
        "HTTP/1.1 200\nContent-Type: text/html\n\n",
    )
    .unwrap();
    fs::write(
        fixture.0.join("json.txt"),
        "HTTP/1.1 200\nContent-Type: application/json\n\n",
    )
    .unwrap();
    assert!(
        fixture
            .run(&["--capture", "A", "html.txt", "--output", "before.json"])
            .status
            .success()
    );
    assert!(
        fixture
            .run(&["--capture", "A", "json.txt", "--output", "after.json"])
            .status
            .success()
    );
    let result = Command::new(env!("CARGO_BIN_EXE_auditglass"))
        .args([
            "web-evidence-compare",
            "--before",
            "before.json",
            "--after",
            "after.json",
        ])
        .current_dir(&fixture.0)
        .output()
        .unwrap();
    assert!(result.status.success());
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["captures"][0]["http_comparison"], "same_code");
    let rule = report["captures"][0]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "doc.csp")
        .unwrap();
    assert_eq!(rule["kind"], "before_only");
    assert!(
        report["limitations"]
            .as_str()
            .unwrap()
            .contains("do not establish remediation")
    );
}
