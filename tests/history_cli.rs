//! Black-box regression of the real 0.2 executable; synthetic local reports only.
use serde_json::{Value, json};
use std::{
    env, fs, io,
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        loop {
            let path = env::temp_dir().join(format!(
                "auditglass-history-{}-{}",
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

    fn put(&self, name: &str, data: impl AsRef<[u8]>) {
        fs::write(self.0.join(name), data).expect("write fixture");
    }

    fn put_json(&self, name: &str, data: &Value) {
        self.put(name, serde_json::to_vec(data).unwrap());
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_auditglass"))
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

const COMPARE: [&str; 5] = [
    "compare",
    "--before",
    "before.json",
    "--after",
    "after.json",
];
const RAW_TITLE: &str = "TITLE_CANARY_01";
const RAW_DETAIL: &str = "DETAIL_CANARY_02";
const RAW_UNKNOWN: &str = "UNKNOWN_CANARY_03";
const RAW_ADVISORY: &str = "ADVISORY_CANARY_04";
const RAW_COMPONENT: &str = "component-canary-05";
const RAW_DOMAIN: &str = "example-history.test";
const RAW_DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn assert_no_raw(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        for marker in [
            RAW_TITLE,
            RAW_DETAIL,
            RAW_UNKNOWN,
            RAW_ADVISORY,
            RAW_COMPONENT,
            RAW_DOMAIN,
            RAW_DIGEST,
        ] {
            assert!(
                !text.contains(marker),
                "output leaked raw synthetic evidence"
            );
        }
    }
}

fn decode(output: &Output) -> Value {
    assert_no_raw(output);
    assert!(
        output.status.success(),
        "command failed: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON")
}

fn rejected(output: &Output) {
    assert_no_raw(output);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty(), "unexpected partial JSON report");
    assert!(!output.stderr.is_empty(), "failure lacks diagnostic");
}

fn finding(id: &str, severity: &str) -> Value {
    json!({"id":id,"severity":severity,"title":RAW_TITLE,"detail":RAW_DETAIL})
}

fn report(case: &str, findings: Vec<Value>, indicators: Vec<String>) -> Value {
    json!({"schema":1,"case_id":case,"findings":findings,"indicators":indicators})
}

fn simple(case: &str) -> Value {
    report(case, vec![], vec![])
}

fn comparisons() -> (Value, Value) {
    (
        report(
            "history-1",
            vec![
                finding("cookie.secure", "low"),
                finding("hsts.age", "medium"),
                finding("mime.nosniff", "info"),
            ],
            vec![
                format!("domain:{RAW_DOMAIN}"),
                format!("sha256:{RAW_DIGEST}"),
            ],
        ),
        report(
            "history-1",
            vec![
                finding("mime.nosniff", "info"),
                finding("hsts.age", "low"),
                finding("doc.csp", "low"),
            ],
            vec![format!("domain:{RAW_DOMAIN}"), "ip:192.0.2.9".to_owned()],
        ),
    )
}

#[test]
fn same_case_compare_reports_observations_and_counts_without_raw_payload() {
    let dir = Fixture::new();
    let (a, b) = comparisons();
    dir.put_json("before.json", &a);
    dir.put_json("after.json", &b);
    let first = dir.run(&COMPARE);
    let second = dir.run(&COMPARE);
    let actual = decode(&first);
    assert_eq!(actual["schema"], 1);
    assert_eq!(actual["case_id"], "history-1");
    assert_eq!(
        actual["added"],
        json!([{"id":"doc.csp","before":null,"after":"low"}])
    );
    assert_eq!(
        actual["not_observed"],
        json!([{"id":"cookie.secure","before":"low","after":null}])
    );
    assert_eq!(
        actual["severity_changed"],
        json!([{"id":"hsts.age","before":"medium","after":"low"}])
    );
    assert_eq!(actual["unchanged"], 1);
    assert_eq!(actual["indicators_added"], 1);
    assert_eq!(actual["indicators_not_observed"], 1);
    assert_eq!(actual["indicators_unchanged"], 1);
    assert_eq!(decode(&second), actual);
    assert_eq!(first.stdout, second.stdout);
    assert!(actual.get("fixed").is_none());
    assert!(actual.get("findings").is_none());
    assert!(actual.get("indicators").is_none());
    assert_eq!(
        serde_json::from_slice::<Value>(&dir.read("before.json")).unwrap(),
        a
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&dir.read("after.json")).unwrap(),
        b
    );
}

#[test]
fn malformed_duplicate_unknown_and_cross_case_inputs_fail_closed() {
    let dir = Fixture::new();
    dir.put_json("before.json", &simple("same-case"));
    let mut unknown_root = simple("same-case");
    unknown_root["unknown"] = json!(RAW_UNKNOWN);
    let mut unknown_nested = report("same-case", vec![finding("cookie.secure", "low")], vec![]);
    unknown_nested["findings"][0]["unknown"] = json!(RAW_UNKNOWN);
    let duplicate_id = report(
        "same-case",
        vec![
            finding("cookie.secure", "low"),
            finding("cookie.secure", "medium"),
        ],
        vec![],
    );
    let duplicate_indicator = report(
        "same-case",
        vec![],
        vec![
            format!("domain:{RAW_DOMAIN}"),
            format!("domain:{RAW_DOMAIN}"),
        ],
    );
    let mut invalid_version = simple("same-case");
    invalid_version["schema"] = json!(2);
    let invalid_severity = report(
        "same-case",
        vec![finding("cookie.secure", RAW_UNKNOWN)],
        vec![],
    );
    for invalid in [
        unknown_root,
        unknown_nested,
        duplicate_id,
        duplicate_indicator,
        invalid_version,
        invalid_severity,
        simple("other-case"),
    ] {
        dir.put_json("after.json", &invalid);
        rejected(&dir.run(&COMPARE));
    }

    for malformed in [
        format!("not JSON {RAW_UNKNOWN}"),
        r#"{"schema":1,"schema":1,"case_id":"same-case","findings":[],"indicators":[]}"#.to_owned(),
        r#"{"schema":1,"case_id":"same-case","findings":[],"indicators":[]"#.to_owned(),
    ] {
        dir.put("after.json", malformed);
        rejected(&dir.run(&COMPARE));
    }

    // Unknown fields are illegal to the receipt/verification path too.
    dir.put(
        "after.json",
        format!(
            r#"{{"schema":1,"case_id":"same-case","findings":[],"indicators":[],"other":"{RAW_UNKNOWN}"}}"#
        ),
    );
    rejected(&dir.run(&["receipt", "--report", "after.json"]));
    rejected(&dir.run(&["verify", "--report", "after.json", "--sha256", HASH]));
}

// Independent SHA-256 reference: Python hashlib of these exact 75 UTF-8 bytes.
const EXACT: &str = "\u{feff}{\r\n  \"schema\":1,\"case_id\":\"hash-case\",\"findings\":[],\"indicators\":[]\r\n}\r\n";
const HASH: &str = "71f2c953dfab014792bd3123ebae6129dc1ce092817377d5fd5ed3a2254ed3c0";

#[test]
fn receipt_and_verify_cover_exact_original_bytes_including_bom_and_crlf() {
    let dir = Fixture::new();
    assert_eq!(EXACT.len(), 75);
    dir.put("report.json", EXACT);
    let value = decode(&dir.run(&["receipt", "--report", "report.json"]));
    assert_eq!(
        value,
        json!({"schema":1,"algorithm":"sha256","sha256":HASH,"bytes":75,"case_id":"hash-case"})
    );
    let original = dir.run(&["verify", "--report", "report.json", "--sha256", HASH]);
    assert_eq!(decode(&original), json!({"schema":1,"verified":true}));

    // Only strip the BOM: JSON meaning stays unchanged yet bytes differ.
    dir.put("report.json", EXACT.trim_start_matches('\u{feff}'));
    let mismatch = dir.run(&["verify", "--report", "report.json", "--sha256", HASH]);
    assert_no_raw(&mismatch);
    assert_eq!(mismatch.status.code(), Some(1));
    let payload: Value = serde_json::from_slice(&mismatch.stdout).unwrap();
    assert_eq!(payload, json!({"schema":1,"verified":false}));
    let second = decode(&dir.run(&["receipt", "--report", "report.json"]));
    assert_ne!(second["sha256"], HASH);
    assert_eq!(second["bytes"], 72);

    for bad in ["1234", RAW_UNKNOWN, "not-a-digest"] {
        rejected(&dir.run(&["verify", "--report", "report.json", "--sha256", bad]));
    }
}

#[test]
fn compare_and_receipt_create_new_outputs_without_overwriting_existing_files() {
    let dir = Fixture::new();
    let (a, b) = comparisons();
    dir.put_json("before.json", &a);
    dir.put_json("after.json", &b);
    let before_bytes = dir.read("before.json");
    let after_bytes = dir.read("after.json");
    let expected_compare = dir.run(&COMPARE);
    decode(&expected_compare);
    let args = [
        "compare",
        "--before",
        "before.json",
        "--after",
        "after.json",
        "--output",
        "new.json",
    ];
    let result = dir.run(&args);
    assert_no_raw(&result);
    assert!(result.status.success());
    assert!(result.stdout.is_empty());
    assert_eq!(dir.read("new.json"), expected_compare.stdout);

    let expected_receipt = dir.run(&["receipt", "--report", "before.json"]);
    decode(&expected_receipt);
    let receipt_args = [
        "receipt",
        "--report",
        "before.json",
        "--output",
        "receipt.json",
    ];
    let result = dir.run(&receipt_args);
    assert_no_raw(&result);
    assert!(result.status.success());
    assert!(result.stdout.is_empty());
    let receipt_bytes = dir.read("receipt.json");
    assert_eq!(receipt_bytes, expected_receipt.stdout);

    for args in [
        &args[..],
        &receipt_args[..],
        &[
            "compare",
            "--before",
            "before.json",
            "--after",
            "after.json",
            "--output",
            "before.json",
        ][..],
        &[
            "receipt",
            "--report",
            "before.json",
            "--output",
            "after.json",
        ][..],
    ] {
        let out = dir.run(args);
        assert_no_raw(&out);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
    assert_eq!(dir.read("before.json"), before_bytes);
    assert_eq!(dir.read("after.json"), after_bytes);
    assert_eq!(dir.read("new.json"), expected_compare.stdout);
    assert_eq!(dir.read("receipt.json"), receipt_bytes);
}

#[test]
fn advisory_evidence_is_an_exact_version_aggregate_not_raw_inventory_or_exploit_claim() {
    let dir = Fixture::new();
    let mut dataset = json!({
        "components":[{"name":RAW_COMPONENT,"version":"1.0.0"}],
        "advisories":[
            {"id":"CVE-2026-1234","name":RAW_COMPONENT,"version":"1.0.0","severity":"medium"},
            {"id":"CVE-2026-1235","name":RAW_COMPONENT,"version":"1.0.1","severity":"high"}
        ]
    });
    let args = [
        "audit",
        "--case",
        "advisory-case",
        "--advisories",
        "local.json",
        "--format",
        "json",
    ];
    dir.put_json("local.json", &dataset);
    let output = dir.run(&args);
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains("CVE-2026-1234") && !text.contains("CVE-2026-1235"));
    let result = decode(&output);
    let findings = result["findings"].as_array().unwrap();
    let matches: Vec<_> = findings
        .iter()
        .filter(|f| f["id"] == "advisory.exact-match")
        .collect();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["severity"], "info");
    let detail = matches[0]["detail"].as_str().unwrap();
    assert!(detail.contains("1 of 1 supplied component/version pairs matched 1 of 2"));
    assert!(detail.contains("medium: 1, high: 0"));
    assert!(detail.contains("not confirmation of vulnerability"));
    assert_eq!(result["indicators"], json!([]));
    // With no exact match, report zero rather than claiming the system is safe.
    dataset["components"][0]["version"] = json!("2.0.0");
    dir.put_json("local.json", &dataset);
    let no_match = decode(&dir.run(&args));
    let findings = no_match["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["id"], "advisory.exact-match");
    assert_eq!(findings[0]["severity"], "info");
    let detail = findings[0]["detail"].as_str().unwrap();
    assert!(detail.contains("0 of 1 supplied component/version pairs matched 0 of 2"));
    assert!(detail.contains("zero matches do not establish security"));

    dataset["components"][0]["unexpected"] = json!(RAW_ADVISORY);
    dir.put_json("local.json", &dataset);
    rejected(&dir.run(&args));
}

#[test]
fn audit_generated_history_is_admitted_by_comparison_and_exact_receipt() {
    let dir = Fixture::new();
    let headers = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "Set-Cookie: synthetic=DETAIL_CANARY_02; Path=/\r\n\r\n"
    );
    dir.put("headers.txt", headers);
    let args = [
        "audit",
        "--case",
        "pipeline-1",
        "--headers",
        "headers.txt",
        "--format",
        "json",
        "--output",
        "before.json",
    ];
    let result = dir.run(&args);
    assert_no_raw(&result);
    assert!(result.status.success());
    assert!(result.stdout.is_empty());

    dir.put(
        "headers.txt",
        headers.replace("Path=/", "Path=/; Secure; HttpOnly; SameSite=Lax"),
    );
    let mut args = args;
    args[8] = "after.json";
    let result = dir.run(&args);
    assert_no_raw(&result);
    assert!(result.status.success());
    assert!(result.stdout.is_empty());

    let comparison = decode(&dir.run(&COMPARE));
    let vanished: Vec<_> = comparison["not_observed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        vanished,
        ["cookie.httponly", "cookie.samesite", "cookie.secure"]
    );
    assert_eq!(comparison["added"], json!([]));
    assert_eq!(comparison["severity_changed"], json!([]));
    assert!(comparison["unchanged"].as_u64().unwrap() > 0);

    let receipt = decode(&dir.run(&["receipt", "--report", "after.json"]));
    assert_eq!(
        receipt["bytes"].as_u64().unwrap(),
        dir.read("after.json").len() as u64
    );
    let digest = receipt["sha256"].as_str().unwrap();
    let verify = decode(&dir.run(&["verify", "--report", "after.json", "--sha256", digest]));
    assert_eq!(verify["verified"], true);
}
