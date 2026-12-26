//! Exercise the real shipping executable, not an in-process surrogate.
//! All fixtures are local, synthetic, and created independently by each test.
use serde_json::Value;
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
                "auditglass-test-{}-{}",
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

const HEADERS: &str = concat!(
    "HTTP/1.1 200 OK\r\n",
    "Content-Type: text/html; charset=utf-8\r\n",
    "Set-Cookie: cookie_identifier_canary=VALUE_CANARY_846; Path=/\r\n",
    "X-Private-Note: <script>TEXT_CANARY_483</script>\r\n",
    "Authorization: Bearer AUTH_CANARY_863\r\n",
    "\r\n",
);
const INVENTORY: &str = r#"{"secure_context":true,"mixed_content_count":0,"third_party_script_count":1,"insecure_form_count":0,"password_form_count":0,"uses_third_party_cookies":false}"#;

const CANARIES: &[&str] = &[
    "cookie_identifier_canary",
    "VALUE_CANARY_846",
    "TEXT_CANARY_483",
    "AUTH_CANARY_863",
    "URL_CANARY_416",
];

fn no_secrets(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        for canary in CANARIES {
            assert!(!text.contains(canary), "output leaked a synthetic canary");
        }
    }
}

fn base_args<'a>(case: &'a str, file: &'a str) -> [&'a str; 7] {
    [
        "audit",
        "--case",
        case,
        "--headers",
        file,
        "--format",
        "json",
    ]
}

#[test]
fn help_needs_neither_files_nor_interactive_input() {
    let dir = Fixture::new();
    let output = dir.run(&["--help"]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .to_ascii_lowercase()
            .contains("audit")
    );
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn all_formats_are_deterministic_and_do_not_echo_secret_evidence() {
    let dir = Fixture::new();
    dir.put("headers.txt", HEADERS);
    dir.put("browser.json", INVENTORY);
    dir.put(
        "indicators.txt",
        "EXAMPLE.test.\r\nexample.test\n192.0.2.9\nhttps://example.test/?secret=URL_CANARY_416\n",
    );
    for format in ["json", "html", "markdown", "csv"] {
        let argv = [
            "audit",
            "--case",
            "qa-1",
            "--headers",
            "headers.txt",
            "--browser",
            "browser.json",
            "--indicators",
            "indicators.txt",
            "--format",
            format,
        ];
        let a = dir.run(&argv);
        let b = dir.run(&argv);
        no_secrets(&a);
        no_secrets(&b);
        assert!(
            a.status.success(),
            "{format}: {:?}",
            String::from_utf8_lossy(&a.stderr)
        );
        assert!(b.status.success(), "{format} repeat failed");
        assert!(!a.stdout.is_empty(), "{format}: empty report");
        assert_eq!(a.stdout, b.stdout, "{format}: nondeterministic report");
        if format == "json" {
            let report: Value = serde_json::from_slice(&a.stdout).expect("valid JSON");
            assert_eq!(report["schema"], 1);
            assert_eq!(report["case_id"], "qa-1");
            assert_eq!(
                report["indicators"],
                serde_json::json!(["domain:example.test", "ip:192.0.2.9"])
            );
            let findings = report["findings"].as_array().expect("findings collection");
            assert!(
                !findings.is_empty(),
                "weak configuration must yield review advice"
            );
            for finding in findings {
                for key in ["id", "severity", "title", "detail"] {
                    assert!(finding[key].is_string(), "missing field {key}");
                }
            }
        }
    }
    assert_eq!(
        fs::read_dir(&dir.0).unwrap().count(),
        3,
        "audit wrote files to input directory"
    );
    assert_eq!(
        fs::read(dir.0.join("headers.txt")).unwrap(),
        HEADERS.as_bytes()
    );
}

#[test]
fn bad_case_path_or_truncated_headers_fail_without_partial_reports() {
    let dir = Fixture::new();
    dir.put("headers.txt", HEADERS);
    dir.put(
        "truncated.txt",
        "HTTP/1.1 200 OK\nSet-Cookie: x=VALUE_CANARY_846\n",
    );
    dir.put("bad-utf8.txt", b"private\xff\0");
    for (case, input) in [
        ("../outside", "headers.txt"),
        ("CASE", "missing.txt"),
        ("CASE", "."),
        ("CASE", "truncated.txt"),
        ("CASE", "bad-utf8.txt"),
    ] {
        let result = dir.run(&base_args(case, input));
        no_secrets(&result);
        assert!(!result.status.success(), "invalid input admitted: {input}");
        assert!(result.stdout.is_empty(), "unexpected partial report");
    }
}

#[test]
fn unexpected_browser_fields_are_not_imported_as_evidence() {
    let dir = Fixture::new();
    dir.put("headers.txt", HEADERS);
    let custom = INVENTORY.replace('{', r#"{"sensitive":"VALUE_CANARY_846","#);
    dir.put("custom.json", custom);
    let result = dir.run(&[
        "audit",
        "--case",
        "qa-2",
        "--headers",
        "headers.txt",
        "--browser",
        "custom.json",
        "--format",
        "json",
    ]);
    no_secrets(&result);
    assert!(
        !result.status.success(),
        "unexpected inventory field silently accepted"
    );
    assert!(result.stdout.is_empty());
}

#[test]
fn modifying_only_cookie_flags_removes_exactly_the_relevant_findings() {
    // Paired same-response control: no changes in MIME, CSP, transport or other checks.
    let dir = Fixture::new();
    dir.put("headers.txt", HEADERS);
    let args = base_args("paired", "headers.txt");
    let parse = |output: Output| {
        no_secrets(&output);
        assert!(output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["id"].as_str().unwrap().to_owned())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = parse(dir.run(&args));
    dir.put(
        "headers.txt",
        HEADERS.replace("Path=/", "Path=/; Secure; HttpOnly; SameSite=Lax"),
    );
    let after = parse(dir.run(&args));
    assert!(after.is_subset(&before));
    let removed: Vec<_> = before.difference(&after).map(String::as_str).collect();
    assert_eq!(
        removed,
        ["cookie.httponly", "cookie.samesite", "cookie.secure"]
    );
}

#[test]
fn bounded_admission_rejects_oversize_indicators_and_duplicate_params() {
    let dir = Fixture::new();
    dir.put("headers.txt", HEADERS);
    let mut large = vec![b'X'; 2 * 1024 * 1024 + 1];
    large[..16].copy_from_slice(b"VALUE_CANARY_846");
    dir.put("large.txt", large);
    let a = dir.run(&[
        "audit",
        "--case",
        "limit",
        "--indicators",
        "large.txt",
        "--format",
        "json",
    ]);
    let b = dir.run(&[
        "audit",
        "--case",
        "first",
        "--headers",
        "headers.txt",
        "--case",
        "second",
    ]);
    for result in [a, b] {
        no_secrets(&result);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}
