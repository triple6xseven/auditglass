//! Black-box regressions for typed redacted header evidence; synthetic local
//! captures only. No server, browser, scanner, or network access.
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    env, fs, io,
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
const CASE: &str = "coverage-witness";
const SOURCE: &str = "headers-PATH_CANARY.json";
const RAW_MARKERS: &[&str] = &[
    "PATH_CANARY",
    "COOKIE_CANARY",
    "SECRET_CANARY",
    "MALFORMED_CANARY",
    "URL_CANARY",
];
const REDACTED: &str = "header.projection-redacted";
const LIMITED: &str = "header.projection-limited";
const FULL_WEAK: &str = "HTTP/1.1 200\r\nContent-Type: text/html\r\nContent-Security-Policy-Report-Only: frame-ancestors 'none'\r\nReferrer-Policy: unsafe-url\r\nSet-Cookie: COOKIE_CANARY=SECRET_CANARY; SameSite=None\r\nX-Private: URL_CANARY\r\n\r\n";
const FULL_ISSUES: &[&str] = &[
    "hsts.absent",
    "mime.nosniff",
    "doc.csp",
    "doc.framing",
    "doc.referrer-wide",
    "cookie.secure",
    "cookie.httponly",
    "cookie.none-insecure",
];

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        loop {
            let path = env::temp_dir().join(format!(
                "auditglass-header-coverage-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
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

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_auditglass"))
            .args(args)
            .current_dir(&self.0)
            .stdin(Stdio::null())
            .output()
            .expect("start auditglass")
    }

    fn audit(&self, source: &str, extra: &[&str]) -> Output {
        let mut args = vec![
            "audit",
            "--case",
            CASE,
            "--headers",
            source,
            "--format",
            "json",
        ];
        args.extend_from_slice(extra);
        self.run(&args)
    }

    fn compare(&self, before: &Value, after: &Value) -> Value {
        self.put_json("before.json", before);
        self.put_json("after.json", after);
        decode(&self.run(&[
            "compare",
            "--before",
            "before.json",
            "--after",
            "after.json",
        ]))
    }

    fn plan(&self) -> Output {
        self.run(&[
            "plan",
            "--case",
            CASE,
            "--profile",
            "web",
            "--headers",
            SOURCE,
        ])
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_no_raw(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        for marker in RAW_MARKERS {
            assert!(
                !text.contains(marker),
                "output leaked raw synthetic evidence: {marker}"
            );
        }
    }
}

fn decode(output: &Output) -> Value {
    assert_no_raw(output);
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.last(), Some(&b'\n'));
    serde_json::from_slice(&output.stdout).expect("valid JSON")
}

fn rejected(output: &Output) {
    assert_no_raw(output);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        output.stdout.is_empty(),
        "partial result escaped a failed review"
    );
    assert!(!output.stderr.is_empty());
}

fn ids(value: &Value) -> BTreeSet<&str> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect()
}

fn set(values: &[&'static str]) -> BTreeSet<&'static str> {
    values.iter().copied().collect()
}

fn assert_findings(report: &Value, expected: &[&'static str]) {
    assert_eq!(report["schema"], 1);
    assert_eq!(report["case_id"], CASE);
    assert_eq!(report.as_object().unwrap().len(), 4);
    let rows = report["findings"].as_array().unwrap();
    assert_eq!(rows.len(), expected.len());
    assert_eq!(ids(&report["findings"]), set(expected));
    for row in rows {
        assert_eq!(row.as_object().unwrap().len(), 4);
        assert!(row["detail"].as_str().is_some());
        assert!(row["title"].as_str().is_some());
        if matches!(row["id"].as_str().unwrap(), REDACTED | LIMITED) {
            assert_eq!(row["severity"], "info");
        }
    }
    assert_eq!(report["indicators"], json!([]));
}

fn projection(status: u16, limited: bool, edited: bool, headers: &[(&str, &str)]) -> Value {
    json!({
        "schema":1,"kind":"auditglass-header-projection","status":status,
        "limited":limited,"edited":edited,
        "fields":headers.iter().map(|(name,value)|json!({"name":name,"value":value})).collect::<Vec<_>>()
    })
}

fn audit_projection(dir: &Fixture, document: &Value, extra: &[&str]) -> Value {
    dir.put_json(SOURCE, document);
    decode(&dir.audit(SOURCE, extra))
}

fn safe_fields() -> [(&'static str, &'static str); 5] {
    [
        ("Content-Type", "text/html"),
        (
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        ),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
    ]
}

#[test]
fn full_and_complete_projection_distinguish_measured_absence_from_redaction() {
    let dir = Fixture::new();
    dir.put("full.headers", FULL_WEAK);
    let full = decode(&dir.audit("full.headers", &[]));
    assert_findings(&full, FULL_ISSUES);
    let raw = projection(
        200,
        false,
        false,
        &[
            ("Content-Type", "text/html"),
            ("Referrer-Policy", "unsafe-url"),
        ],
    );
    let typed = audit_projection(&dir, &raw, &[]);
    assert_findings(
        &typed,
        &[REDACTED, "hsts.absent", "mime.nosniff", "doc.referrer-wide"],
    );
    let first = dir.audit(SOURCE, &[]);
    let second = dir.audit(SOURCE, &[]);
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(decode(&first), typed);
    // Legacy full remains full; absence of CSP/framing is a reported gap, not
    // implied by the typed projection even when X-Frame-Options was omitted.
    let typed_safe = audit_projection(&dir, &projection(200, false, false, &safe_fields()), &[]);
    assert_findings(&typed_safe, &[REDACTED]);
    let empty = audit_projection(&dir, &projection(200, false, false, &[]), &[]);
    assert_findings(
        &empty,
        &[REDACTED, "doc.type-unknown", "hsts.absent", "mime.nosniff"],
    );
}

#[test]
fn typed_limited_or_editor_modified_projection_is_not_a_complete_header_capture() {
    let dir = Fixture::new();
    for (limited, edited) in [(true, false), (false, true), (true, true)] {
        // Deliberately omit known controls: those omissions cannot themselves
        // be observations when the source was truncated or edited.
        for fields in [
            vec![],
            vec![
                ("Content-Type", "text/html"),
                ("Referrer-Policy", "unsafe-url"),
            ],
            safe_fields().to_vec(),
        ] {
            let typed = audit_projection(&dir, &projection(200, limited, edited, &fields), &[]);
            assert_findings(&typed, &[REDACTED, LIMITED]);
        }
    }
}

#[test]
fn malformed_media_type_is_unknown_instead_of_a_false_clean_full_capture() {
    let dir = Fixture::new();
    for media in [
        "not a media type",
        "text",
        "text/",
        "/html",
        "text/html, application/json",
    ] {
        let raw = format!(
            "HTTP/1.1 200\nContent-Type: {media}\nStrict-Transport-Security: max-age=3600\nX-Content-Type-Options: nosniff\n\n"
        );
        dir.put("malformed.headers", raw);
        assert_findings(
            &decode(&dir.audit("malformed.headers", &[])),
            &["doc.type-unknown"],
        );
    }
    let raw = "HTTP/1.1 200\nContent-Type: application/vnd.example+json; charset=UTF-8\nStrict-Transport-Security: max-age=3600\nX-Content-Type-Options: nosniff\n\n";
    dir.put("valid.headers", raw);
    assert_findings(&decode(&dir.audit("valid.headers", &[])), &[]);

    // Duplicate JSON keys are rejected, but multiple response field values
    // are not deduplicated: retain ambiguous control evidence in both formats.
    let fields = [
        ("Content-Type", "text/html"),
        ("Content-Type", "application/json"),
        ("Strict-Transport-Security", "max-age=0"),
        ("Strict-Transport-Security", "max-age=3600"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Content-Type-Options", "nosniff"),
    ];
    let typed = audit_projection(&dir, &projection(200, false, false, &fields), &[]);
    assert_findings(
        &typed,
        &[
            REDACTED,
            "doc.type-unknown",
            "hsts.age",
            "hsts.multiple",
            "mime.nosniff",
        ],
    );
    let raw = "HTTP/1.1 200\nContent-Type: text/html\nContent-Type: application/json\nStrict-Transport-Security: max-age=0\nStrict-Transport-Security: max-age=3600\nX-Content-Type-Options: nosniff\nX-Content-Type-Options: nosniff\n\n";
    dir.put("ambiguous.headers", raw);
    assert_findings(
        &decode(&dir.audit("ambiguous.headers", &[])),
        &[
            "doc.type-unknown",
            "hsts.age",
            "hsts.multiple",
            "mime.nosniff",
        ],
    );
}

#[test]
fn projection_plan_carries_exact_coverage_findings_and_no_raw_fields() {
    let dir = Fixture::new();
    let typed = projection(200, true, false, &safe_fields());
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend(serde_json::to_vec(&typed).unwrap());
    dir.put(SOURCE, &bytes);
    let audit = decode(&dir.audit(SOURCE, &[]));
    assert_findings(&audit, &[REDACTED, LIMITED]);
    let first = dir.plan();
    let second = dir.plan();
    assert_eq!(first.stdout, second.stdout);
    let plan = decode(&first);
    let header = plan["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "headers")
        .unwrap();
    assert_eq!(header["status"], "completed");
    assert_eq!(header["observation_count"], 2);
    assert_eq!(header["evidence"]["schema"], 1);
    assert_eq!(header["evidence"].as_object().unwrap().len(), 2);
    let mut findings = header["evidence"]["findings"].as_array().unwrap().clone();
    findings.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    assert_eq!(json!(findings), audit["findings"]);
    assert_eq!(header["result_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(plan["completed"], 1);
    assert_eq!(plan["failed"], 0);
    assert_eq!(fs::read(dir.0.join(SOURCE)).unwrap(), bytes);
}

const REDACTED_ISSUES: &[&str] = &[
    "doc.csp",
    "doc.framing",
    "cookie.secure",
    "cookie.httponly",
    "cookie.none-insecure",
];
const MEASURED_ISSUES: &[&str] = &["hsts.absent", "mime.nosniff", "doc.referrer-wide"];

fn assert_change_direction(changes: &Value, before: bool) {
    for row in changes.as_array().unwrap() {
        assert_eq!(row.as_object().unwrap().len(), 3);
        assert_eq!(row["before"].is_string(), before);
        assert_eq!(row["after"].is_string(), !before);
        assert_eq!(row[if before { "after" } else { "before" }], Value::Null);
    }
}

#[test]
fn comparison_marks_csp_and_cookie_evidence_uncomparable_in_both_directions() {
    let dir = Fixture::new();
    dir.put("full.headers", FULL_WEAK);
    let full = decode(&dir.audit("full.headers", &[]));
    let projected = audit_projection(&dir, &projection(200, false, false, &safe_fields()), &[]);
    assert_findings(&full, FULL_ISSUES);
    assert_findings(&projected, &[REDACTED]);
    for (before, after, full_first) in [(&full, &projected, true), (&projected, &full, false)] {
        let diff = dir.compare(before, after);
        assert_eq!(diff["schema"], 1);
        assert_eq!(diff["case_id"], CASE);
        assert_eq!(ids(&diff["not_comparable"]), set(REDACTED_ISSUES));
        assert_change_direction(&diff["not_comparable"], full_first);
        let measured = if full_first { "not_observed" } else { "added" };
        let markers = if full_first { "added" } else { "not_observed" };
        assert_eq!(ids(&diff[measured]), set(MEASURED_ISSUES));
        assert_eq!(ids(&diff[markers]), set(&[REDACTED]));
        assert_change_direction(&diff[measured], full_first);
        assert_change_direction(&diff[markers], !full_first);
        assert_eq!(diff["unchanged"], 0);
        assert_eq!(diff["severity_changed"], json!([]));
        assert!(diff.get("fixed").is_none());
    }
}

#[test]
fn limited_coverage_does_not_hide_unrelated_browser_observations() {
    let dir = Fixture::new();
    dir.put("full.headers", FULL_WEAK);
    let browser = json!({"secure_context":true,"mixed_content_count":1,"third_party_script_count":0,"insecure_form_count":0,"password_form_count":0,"uses_third_party_cookies":false});
    dir.put_json("browser.json", &browser);
    let full = decode(&dir.audit("full.headers", &["--browser", "browser.json"]));
    assert_eq!(ids(&full["findings"]).len(), 9);
    assert!(ids(&full["findings"]).contains("browser.mixed-content"));
    let limited = audit_projection(&dir, &projection(200, false, true, &safe_fields()), &[]);
    let unchanged = dir.compare(&limited, &limited);
    assert_eq!(unchanged["unchanged"], 2);
    assert!(unchanged.get("not_comparable").is_none());
    for (before, after, full_first) in [(&full, &limited, true), (&limited, &full, false)] {
        let diff = dir.compare(before, after);
        assert_eq!(ids(&diff["not_comparable"]), set(FULL_ISSUES));
        assert_change_direction(&diff["not_comparable"], full_first);
        assert_eq!(
            ids(&diff[if full_first { "not_observed" } else { "added" }]),
            set(&["browser.mixed-content"])
        );
        assert_eq!(
            ids(&diff[if full_first { "added" } else { "not_observed" }]),
            set(&[REDACTED, LIMITED])
        );
    }
}

#[test]
fn explicit_legacy_partial_markers_do_not_infer_removed_header_issues() {
    let dir = Fixture::new();
    dir.put("full.headers", FULL_WEAK);
    let full = decode(&dir.audit("full.headers", &[]));
    dir.put("partial.headers", "HTTP/1.1 200\nContent-Type: not a media type\nSet-Cookie: COOKIE_CANARY\nStrict-Transport-Security: max-age=3600\nX-Content-Type-Options: nosniff\n\n");
    let partial = decode(&dir.audit("partial.headers", &[]));
    assert_findings(&partial, &["doc.type-unknown", "cookie.unparsed"]);
    let diff = dir.compare(&full, &partial);
    assert_eq!(
        ids(&diff["not_comparable"]),
        set(&[
            "doc.csp",
            "doc.framing",
            "doc.referrer-wide",
            "cookie.secure",
            "cookie.httponly",
            "cookie.none-insecure"
        ])
    );
    assert_eq!(
        ids(&diff["not_observed"]),
        set(&["hsts.absent", "mime.nosniff"])
    );
    assert_eq!(
        ids(&diff["added"]),
        set(&["doc.type-unknown", "cookie.unparsed"])
    );
}

#[test]
fn projection_admission_rejects_malformed_or_noncanonical_fields_even_if_limited() {
    let dir = Fixture::new();
    let baseline = projection(200, false, false, &safe_fields());
    let mut variants = Vec::new();
    for (key, value) in [
        ("schema", json!(2)),
        ("kind", json!("MALFORMED_CANARY")),
        ("status", json!(199)),
        ("status", json!(600)),
        ("status", json!("200")),
        ("limited", json!("false")),
        ("edited", json!(0)),
        ("fields", json!({})),
        ("unknown", json!("SECRET_CANARY")),
    ] {
        let mut bad = baseline.clone();
        bad[key] = value;
        variants.push(bad);
    }
    let mut missing = baseline.clone();
    missing.as_object_mut().unwrap().remove("edited");
    variants.push(missing);
    for (name, value) in [
        ("Set-Cookie", "COOKIE_CANARY=SECRET_CANARY"),
        ("Content-Security-Policy", "default-src SECRET_CANARY"),
        ("Authorization", "SECRET_CANARY"),
        ("Location", "https://URL_CANARY.example.invalid/path"),
        ("Content-Type", "text/html; boundary=SECRET_CANARY"),
        ("Content-Type", "not a media type"),
        ("content-type", "text/html"),
        (
            "X-Frame-Options",
            "ALLOW-FROM https://URL_CANARY.example.invalid/",
        ),
        ("Strict-Transport-Security", "max-age=+42"),
        ("Strict-Transport-Security", "max-age=42\nSECRET_CANARY"),
        ("Referrer-Policy", "unsafe-url, SECRET_CANARY"),
    ] {
        // Flags cannot bypass strict admission of sanitized data.
        variants.push(projection(200, true, true, &[(name, value)]));
    }
    let mut wrong_row = baseline.clone();
    wrong_row["fields"][0]["extra"] = json!("SECRET_CANARY");
    variants.push(wrong_row);
    let mut wrong_value = baseline.clone();
    wrong_value["fields"][0]["value"] = json!(false);
    variants.push(wrong_value);
    variants.push(projection(
        200,
        false,
        false,
        &[("X-Frame-Options", "DENY"); 33],
    ));
    let large_hsts = "max-age=1234567890123456; ".repeat(18) + "max-age=1234567890123456";
    assert!(large_hsts.len() <= 512);
    variants.push(projection(
        200,
        true,
        false,
        &[("Strict-Transport-Security", large_hsts.as_str()); 32],
    ));
    for bad in variants {
        dir.put_json(SOURCE, &bad);
        rejected(&dir.audit(SOURCE, &["--output", "must-not-exist.json"]));
        assert!(!dir.0.join("must-not-exist.json").exists());
    }
    for malformed in [
        r#"{"schema":1,"schema":1,"kind":"auditglass-header-projection","status":200,"limited":false,"edited":false,"fields":[]}"#,
        r#"{"schema":1,"kind":"auditglass-header-projection","status":200,"limited":false,"edited":false,"fields":[{"name":"Content-Type","name":"Content-Type","value":"text/html"}]}"#,
        r#"{"schema":1,"kind":"auditglass-header-projection","status":200,"limited":false,"edited":false,"fields":[]} {}"#,
        "{MALFORMED_CANARY",
    ] {
        dir.put(SOURCE, malformed);
        rejected(&dir.audit(SOURCE, &["--output", "must-not-exist.json"]));
        assert!(!dir.0.join("must-not-exist.json").exists());
    }
    let mut double_bom = vec![0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF];
    double_bom.extend(serde_json::to_vec(&baseline).unwrap());
    dir.put(SOURCE, &double_bom);
    rejected(&dir.audit(SOURCE, &["--output", "must-not-exist.json"]));
    assert!(!dir.0.join("must-not-exist.json").exists());
    // Plans record failed admission rather than a completed zero-observation step.
    let plan = decode(&dir.plan());
    let header = plan["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "headers")
        .unwrap();
    assert_eq!(header["status"], "failed");
    assert_eq!(header["observation_count"], 0);
    assert_eq!(header["evidence"], Value::Null);
    assert_eq!(header["result_sha256"], Value::Null);
}
