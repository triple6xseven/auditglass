//! Exercise the real desktop worker without constructing an OS window.
//! Every evidence artifact is synthetic and local.
use auditglass_desktop::model::{Job, OutputFormat, ResultData, run};
use serde_json::{Value, json};
use std::{
    env, fs, io,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        loop {
            let path = env::temp_dir().join(format!(
                "auditglass-δοκιμή-{}-{}",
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

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn put(&self, name: &str, data: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, data).expect("write fixture");
        path
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.path(name)).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const HEADERS: &str = concat!(
    "HTTP/1.1 200 OK\r\n",
    "Content-Type: text/html; charset=utf-8\r\n",
    "Set-Cookie: synthetic_name_canary=VALUE_CANARY_01; Path=/\r\n",
    "X-Note: Łódź – Δ – <script>TEXT_CANARY_02</script>\r\n",
    "Authorization: Bearer AUTH_CANARY_03\r\n",
    "\r\n"
);
const BROWSER: &str = r#"{"secure_context":true,"mixed_content_count":0,"third_party_script_count":1,"insecure_form_count":0,"password_form_count":0,"uses_third_party_cookies":false}"#;
const INDICATORS: &str =
    "EXAMPLE.test.\r\nexample.test\n192.0.2.9\nhttps://example.test/?secret=URL_CANARY_04\n";
const ADVISORIES: &str = r#"{"components":[{"name":"component-canary-05","version":"1.0.0"}],"advisories":[{"id":"CVE-2026-1234","name":"component-canary-05","version":"1.0.0","severity":"medium"}]}"#;
const CANARIES: &[&str] = &[
    "synthetic_name_canary",
    "VALUE_CANARY_01",
    "TEXT_CANARY_02",
    "AUTH_CANARY_03",
    "URL_CANARY_04",
    "component-canary-05",
    "CVE-2026-1234",
];

fn no_raw(bytes: &[u8]) {
    let output = String::from_utf8_lossy(bytes);
    for marker in CANARIES {
        assert!(
            !output.contains(marker),
            "output leaked synthetic raw evidence"
        );
    }
}

fn audit(case: &str, headers: PathBuf) -> Job {
    Job::Audit {
        case_id: case.to_owned(),
        headers: Some(headers),
        browser: None,
        indicators: None,
        advisories: None,
    }
}

fn export(result: Arc<ResultData>, path: PathBuf, format: OutputFormat) -> ResultData {
    run(Job::Export {
        result,
        path,
        format,
    })
    .expect("export")
}

#[test]
fn desktop_audit_matches_core_with_unicode_paths_and_utf8_boms() {
    let dir = Fixture::new();
    let headers = dir.put("заголовки.txt", format!("\u{feff}{HEADERS}"));
    let browser = dir.put("浏览器.json", format!("\u{feff}{BROWSER}"));
    let indicators = dir.put("indicadores.txt", format!("\u{feff}{INDICATORS}"));
    let advisories = dir.put("porady.json", ADVISORIES);
    let result = run(Job::Audit {
        case_id: "office-review".into(),
        headers: Some(headers),
        browser: Some(browser),
        indicators: Some(indicators),
        advisories: Some(advisories),
    })
    .expect("desktop audit");
    let ResultData::Audit(actual) = result else {
        panic!("wrong worker result variant");
    };
    let expected = auditglass::analyze_with_advisories(
        auditglass::Inputs {
            case_id: "office-review",
            headers: Some(HEADERS),
            browser: Some(BROWSER),
            indicators: Some(INDICATORS),
        },
        Some(ADVISORIES),
    )
    .expect("core audit");
    assert_eq!(actual, expected);
    assert_eq!(actual.indicators, ["domain:example.test", "ip:192.0.2.9"]);
    no_raw(&serde_json::to_vec(&actual).unwrap());
    assert_eq!(
        fs::read_dir(&dir.0).unwrap().count(),
        4,
        "audit wrote extra files"
    );
}

#[test]
fn desktop_exports_equal_core_renderers_with_json_newline_and_preserve_sources() {
    let dir = Fixture::new();
    let header_file = dir.put("headers.txt", HEADERS);
    let result = run(audit("export-case", header_file)).expect("audit result");
    let ResultData::Audit(report) = &result else {
        panic!("wrong worker result variant");
    };
    // These are also the CLI v0.2 report rendering entry points.
    let mut expected = [
        (
            "export.json",
            OutputFormat::Json,
            serde_json::to_string_pretty(report).unwrap(),
        ),
        (
            "export.md",
            OutputFormat::Markdown,
            auditglass::report::markdown(report),
        ),
        (
            "export.html",
            OutputFormat::Html,
            auditglass::report::html(report),
        ),
        (
            "export.csv",
            OutputFormat::Csv,
            auditglass::report::csv(report),
        ),
    ];
    let result = Arc::new(result);
    for (name, format, bytes) in &mut expected {
        if !bytes.ends_with('\n') {
            bytes.push('\n');
        }
        assert!(matches!(
            export(Arc::clone(&result), dir.path(name), *format),
            ResultData::Exported
        ));
        let actual = dir.read(name);
        no_raw(&actual);
        assert_eq!(actual, bytes.as_bytes());
        assert_eq!(actual.last(), Some(&b'\n'));
    }
    let report: Value = serde_json::from_slice(&dir.read("export.json")).unwrap();
    assert_eq!(report["schema"], 1);
    assert_eq!(report["case_id"], "export-case");
    assert_eq!(dir.read("headers.txt"), HEADERS.as_bytes());
}

#[test]
fn desktop_generated_snapshots_compare_and_round_trip_receipt() {
    let dir = Fixture::new();
    let source = dir.put("weak.txt", HEADERS);
    let strong = dir.put(
        "strong.txt",
        HEADERS.replace("Path=/", "Path=/; Secure; HttpOnly; SameSite=Lax"),
    );
    let before = Arc::new(run(audit("pipeline-case", source)).unwrap());
    let after = Arc::new(run(audit("pipeline-case", strong)).unwrap());
    let before_path = dir.path("before.json");
    let after_path = dir.path("after.json");
    export(before, before_path.clone(), OutputFormat::Json);
    export(after, after_path.clone(), OutputFormat::Json);
    let comparison = run(Job::Compare {
        before: before_path,
        after: after_path.clone(),
    })
    .unwrap();
    let ResultData::Comparison(ref cmp) = comparison else {
        panic!("wrong compare variant");
    };
    assert_eq!(cmp.case_id, "pipeline-case");
    let lost: Vec<_> = cmp
        .not_observed
        .iter()
        .map(|change| change.id.as_str())
        .collect();
    assert_eq!(
        lost,
        ["cookie.httponly", "cookie.samesite", "cookie.secure"]
    );
    assert!(cmp.added.is_empty() && cmp.severity_changed.is_empty());
    assert!(cmp.unchanged > 0);
    let comparison_path = dir.path("comparison.json");
    export(Arc::new(comparison), comparison_path, OutputFormat::Json);
    let actual = dir.read("comparison.json");
    no_raw(&actual);

    let result = run(Job::Receipt {
        report: after_path.clone(),
    })
    .unwrap();
    let ResultData::Receipt(ref receipt) = result else {
        panic!("wrong receipt variant");
    };
    assert_eq!(receipt.bytes, dir.read("after.json").len());
    assert_eq!(receipt.case_id, "pipeline-case");
    let digest = receipt.sha256.clone();
    let verified = run(Job::Verify {
        report: after_path,
        expected: digest,
    })
    .unwrap();
    assert!(matches!(verified, ResultData::Verified(true)));
    export(
        Arc::new(result),
        dir.path("receipt.json"),
        OutputFormat::Json,
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&dir.read("receipt.json")).unwrap()["algorithm"],
        "sha256"
    );
}

// Independent reference SHA-256 from Python hashlib on exactly these 75 bytes.
const EXACT: &str = "\u{feff}{\r\n  \"schema\":1,\"case_id\":\"hash-case\",\"findings\":[],\"indicators\":[]\r\n}\r\n";
const HASH: &str = "71f2c953dfab014792bd3123ebae6129dc1ce092817377d5fd5ed3a2254ed3c0";

#[test]
fn desktop_receipt_does_not_remove_original_bom_when_hashing() {
    let dir = Fixture::new();
    let path = dir.put("report.json", EXACT);
    let receipt = run(Job::Receipt {
        report: path.clone(),
    })
    .unwrap();
    let ResultData::Receipt(receipt) = receipt else {
        panic!("wrong receipt variant");
    };
    assert_eq!(receipt.algorithm, "sha256");
    assert_eq!(receipt.bytes, 75);
    assert_eq!(receipt.sha256, HASH);
    assert_eq!(receipt.case_id, "hash-case");
    let result = run(Job::Verify {
        report: path.clone(),
        expected: HASH.to_uppercase(),
    })
    .unwrap();
    assert!(matches!(result, ResultData::Verified(true)));

    // Report semantics stay unchanged but byte identity is lost.
    dir.put("report.json", EXACT.trim_start_matches('\u{feff}'));
    assert!(matches!(
        run(Job::Verify {
            report: path.clone(),
            expected: HASH.to_owned()
        })
        .unwrap(),
        ResultData::Verified(false)
    ));
    assert!(
        run(Job::Verify {
            report: path,
            expected: "bad-hash".to_owned()
        })
        .is_err()
    );
}

#[test]
fn desktop_worker_rejects_bad_inputs_and_never_overwrites_or_uses_unsupported_export() {
    let dir = Fixture::new();
    let path = dir.put("report.json", EXACT);
    let receipt = Arc::new(
        run(Job::Receipt {
            report: path.clone(),
        })
        .unwrap(),
    );
    let occupied = dir.put("occupied.json", b"do not replace");
    for target in [occupied.clone(), path.clone()] {
        assert!(
            run(Job::Export {
                result: Arc::clone(&receipt),
                path: target,
                format: OutputFormat::Json,
            })
            .is_err()
        );
    }
    assert_eq!(dir.read("occupied.json"), b"do not replace");
    assert_eq!(dir.read("report.json"), EXACT.as_bytes());

    let impossible = dir.path("unsupported.html");
    assert!(
        run(Job::Export {
            result: receipt,
            path: impossible.clone(),
            format: OutputFormat::Html,
        })
        .is_err()
    );
    assert!(!impossible.exists(), "unsupported export wrote output");

    let malformed = dir.put("malformed.json", r#"{"schema":1,"case_id":"hash-case","findings":[],"indicators":[],"secret":"VALUE_CANARY_01"}"#);
    let wrong = dir.put(
        "wrong.json",
        json!({"schema":1,"case_id":"other","findings":[],"indicators":[]}).to_string(),
    );
    for name in [malformed.clone(), wrong] {
        assert!(
            run(Job::Compare {
                before: path.clone(),
                after: name
            })
            .is_err()
        );
    }
    let error = run(Job::Receipt { report: malformed });
    assert!(error.is_err());
    // Diagnostic must never echo raw JSON; require the text to be rendered using Display.
    if let Err(e) = error {
        no_raw(e.to_string().as_bytes());
    }

    for candidate in [dir.path("missing"), dir.0.clone()] {
        assert!(run(audit("valid-case", candidate)).is_err());
    }
    assert!(run(audit("../invalid", path)).is_err());
}
