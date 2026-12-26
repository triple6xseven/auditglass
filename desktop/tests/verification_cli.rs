//! Black-box verification of the actual desktop lab CLI. Every connection
//! is directed to explicitly selected, fresh numeric-loopback fixtures
//! owned by this test. No external targets, payloads, or scanner execution.
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
const CASE: &str = "owned-header-lab";
const SOURCE: &str = "манифест-PATH_CANARY.json";
const DEST: &str = "evidence.json";
const WEAK_PATH: &str = "/PATH_CANARY-weak";
const HARD_PATH: &str = "/PATH_CANARY-hard";
const PARTIAL_PATH: &str = "/PATH_CANARY-partial";
const DROP_PATH: &str = "/PATH_CANARY-drop";
const REDIRECT_PATH: &str = "/PATH_CANARY-redirect";
const TARGET_PATH: &str = "/PATH_CANARY-target";
const PRIVATE_MARKERS: &[&str] = &[
    "PATH_CANARY",
    "COOKIE_CANARY",
    "SECRET_CANARY",
    "IGNORED_CANARY",
    "MALFORMED_CANARY",
    "127.0.0.1",
    "http://",
];
const WEAK_RULES: &[&str] = &[
    "cookie.httponly",
    "cookie.none-insecure",
    "cookie.secure",
    "doc.csp",
    "doc.framing",
    "doc.referrer-wide",
    "hsts.absent",
    "mime.nosniff",
];
const SAFE_CONTROL_FIELDS: &str = concat!(
    "Content-Type: text/html; charset=utf-8\r\n",
    "Strict-Transport-Security: max-age=31536000\r\n",
    "X-Content-Type-Options: nosniff\r\n",
    "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n",
    "Referrer-Policy: no-referrer\r\n",
    "Set-Cookie: COOKIE_CANARY=SECRET_CANARY; Secure; HttpOnly; SameSite=Strict\r\n",
);
const WEAK_FIELDS: &str = concat!(
    "Content-Type: text/html\r\n",
    "Content-Security-Policy-Report-Only: frame-ancestors 'none'\r\n",
    "Referrer-Policy: unsafe-url\r\n",
    "Set-Cookie: COOKIE_CANARY=SECRET_CANARY; SameSite=None\r\n",
);
const PARTIAL_FIELDS: &str = concat!(
    "Content-Type: not a media type\r\n",
    "Strict-Transport-Security: max-age=31536000\r\n",
    "X-Content-Type-Options: nosniff\r\n",
);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        loop {
            let path = env::temp_dir().join(format!(
                "auditglass-verification-{}-{}",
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

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_auditglass-labcheck"))
            .args(args)
            .current_dir(&self.0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start verification executable");
        // Drain both pipes while the child runs (Windows pipes can have a
        // smaller capacity than a four-probe JSON report). Do not wait for
        // exit before reading, even when the response is expected small.
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let out_thread = thread::spawn(move || {
            let mut bytes = Vec::new();
            stdout.read_to_end(&mut bytes).unwrap();
            bytes
        });
        let err_thread = thread::spawn(move || {
            let mut bytes = Vec::new();
            stderr.read_to_end(&mut bytes).unwrap();
            bytes
        });
        // Bounded local fixtures should finish immediately. A regression must
        // not leave a hung subprocess/listener or block the CI machine forever.
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(result);
                }
            }
        };
        let stdout = out_thread.join().expect("verification stdout");
        let stderr = err_thread.join().expect("verification stderr");
        Output {
            status: status.expect("verification process did not complete"),
            stdout,
            stderr,
        }
    }

    fn check(&self, extra: &[&str]) -> Output {
        let mut args = vec!["--i-own-target", "--manifest", SOURCE];
        args.extend_from_slice(extra);
        self.run(&args)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Request {
    line: String,
    has_credentials: bool,
    declares_body: bool,
    body_bytes: usize,
}

fn read_request(stream: &mut TcpStream) -> io::Result<Request> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut raw = Vec::new();
    let mut chunk = [0; 1024];
    let end = loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 || raw.len() + n > 8192 {
            return Err(io::Error::other("incomplete or oversized test request"));
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let text = std::str::from_utf8(&raw[..end]).map_err(io::Error::other)?;
    let mut lines = text.lines();
    let line = lines.next().unwrap_or_default().to_owned();
    let mut has_credentials = false;
    let mut declares_body = false;
    for (name, value) in lines.filter_map(|row| row.split_once(':')) {
        has_credentials |= ["cookie", "authorization", "proxy-authorization"]
            .iter()
            .any(|key| name.eq_ignore_ascii_case(key));
        declares_body |= name.eq_ignore_ascii_case("transfer-encoding")
            || (name.eq_ignore_ascii_case("content-length") && value.trim() != "0");
    }
    Ok(Request {
        line,
        has_credentials,
        declares_body,
        body_bytes: raw.len() - end,
    })
}

fn response(status: u16, fields: &str) -> String {
    format!(
        "HTTP/1.1 {status} Lab\r\n{fields}X-Private: IGNORED_CANARY\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

/// One tiny test-owned HTTP service. Each route is a static response, or
/// None to close the connection without a response. It never proxies,
/// redirects itself, executes requests, or contacts another service.
struct Lab {
    port: u16,
    stop: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Request>>>,
    worker: Option<JoinHandle<()>>,
}
impl Lab {
    fn new(routes: &[(&str, Option<String>)]) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind owned loopback fixture");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let routes = routes
            .iter()
            .map(|(path, reply)| (path.to_string(), reply.clone()))
            .collect::<BTreeMap<_, _>>();
        let (worker_stop, worker_connections, worker_requests) = (
            Arc::clone(&stop),
            Arc::clone(&connections),
            Arc::clone(&requests),
        );
        let worker = thread::spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        worker_connections.fetch_add(1, Ordering::Relaxed);
                        if let Ok(request) = read_request(&mut stream) {
                            let path = request
                                .line
                                .split_ascii_whitespace()
                                .nth(1)
                                .unwrap_or_default();
                            match routes.get(path) {
                                Some(Some(reply)) => {
                                    let _ = stream.write_all(reply.as_bytes());
                                }
                                Some(None) => {}
                                None => {
                                    let _ = stream
                                        .write_all(response(404, SAFE_CONTROL_FIELDS).as_bytes());
                                }
                            }
                            worker_requests.lock().unwrap().push(request);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(e) => panic!("test listener failed: {e}"),
                }
            }
        });
        Self {
            port,
            stop,
            connections,
            requests,
            worker: Some(worker),
        }
    }

    fn assert_requests(&self, paths: &[&str]) {
        // Allow the listener to observe a forbidden late connect before we
        // assert the exact connection count. No active test request is added.
        thread::sleep(Duration::from_millis(30));
        let requests = self.requests.lock().unwrap();
        assert_eq!(self.connections.load(Ordering::Relaxed), paths.len());
        assert_eq!(requests.len(), paths.len());
        for (request, path) in requests.iter().zip(paths) {
            assert_eq!(request.line, format!("HEAD {path} HTTP/1.1"));
            assert!(!request.has_credentials);
            assert!(!request.declares_body);
            assert_eq!(request.body_bytes, 0);
        }
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn probe(id: &str, port: u16, path: &str, status: u16, rules: &[&str]) -> Value {
    json!({"id":id,"port":port,"path":path,"expected_status":status,"expected_rules":rules})
}
fn manifest(probes: Vec<Value>) -> Value {
    json!({"schema":1,"case_id":CASE,"probes":probes})
}

fn no_raw(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    for marker in PRIVATE_MARKERS {
        assert!(
            !text.contains(marker),
            "verification output leaked a raw marker: {marker}"
        );
    }
}
fn output_report(output: &Output, code: i32) -> Value {
    no_raw(&output.stdout);
    no_raw(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.last(), Some(&b'\n'));
    serde_json::from_slice(&output.stdout).expect("typed verification JSON")
}
fn rejected(output: &Output, code: i32) {
    no_raw(&output.stdout);
    no_raw(&output.stderr);
    assert_eq!(output.status.code(), Some(code));
    assert!(output.stdout.is_empty(), "admission emitted partial output");
    assert!(!output.stderr.is_empty());
}
fn assert_report(report: &Value, counts: [usize; 5]) {
    let [matched, mismatched, partial, errors, cancelled] = counts;
    assert_eq!(report.as_object().unwrap().len(), 8);
    assert_eq!(report["schema"], 1);
    assert_eq!(report["case_id"], CASE);
    assert_eq!(report["matched"], matched);
    assert_eq!(report["mismatched"], mismatched);
    assert_eq!(report["partial"], partial);
    assert_eq!(report["errors"], errors);
    assert_eq!(report["cancelled"], cancelled);
    let rows = report["probes"].as_array().unwrap();
    assert_eq!(rows.len(), counts.iter().sum::<usize>());
    for row in rows {
        assert_eq!(
            row.as_object().unwrap().len(),
            11,
            "unexpected raw or derived fields"
        );
        assert!(row.get("path").is_none());
        assert!(row.get("port").is_none());
        assert!(row["note"].is_string());
    }
}
fn assert_matched(row: &Value, id: &str, status: u16, rules: &[&str]) {
    assert_eq!(row["id"], id);
    assert_eq!(row["state"], "matched");
    assert_eq!(row["matches"], true);
    assert_eq!(row["status"], status);
    assert_eq!(row["expected_status"], status);
    assert!(row["elapsed_ms"].is_u64());
    assert_eq!(row["expected_rules"], json!(rules));
    assert_eq!(row["observed_rules"], json!(rules));
    assert_eq!(row["missing_rules"], json!([]));
    assert_eq!(row["unexpected_rules"], json!([]));
    assert!(
        row["note"]
            .as_str()
            .unwrap()
            .contains("does not establish safety")
    );
}

#[test]
fn actual_weak_and_hardened_headers_match_literal_expectations_without_redirect_or_credentials() {
    let destination = Lab::new(&[(TARGET_PATH, Some(response(200, SAFE_CONTROL_FIELDS)))]);
    let redirect_fields = format!(
        "{SAFE_CONTROL_FIELDS}Location: http://127.0.0.1:{}{TARGET_PATH}\r\n",
        destination.port
    );
    let lab = Lab::new(&[
        (WEAK_PATH, Some(response(200, WEAK_FIELDS))),
        (HARD_PATH, Some(response(200, SAFE_CONTROL_FIELDS))),
        (REDIRECT_PATH, Some(response(302, &redirect_fields))),
    ]);
    let dir = Fixture::new();
    let mut unordered = WEAK_RULES.to_vec();
    unordered.reverse();
    let value = manifest(vec![
        probe("weak", lab.port, WEAK_PATH, 200, &unordered),
        probe("hard", lab.port, HARD_PATH, 200, &[]),
        probe("redirect", lab.port, REDIRECT_PATH, 302, &[]),
    ]);
    // Real Windows-first contract: UTF-8 BOM and Unicode local filename.
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend(serde_json::to_vec(&value).unwrap());
    dir.put(SOURCE, &bytes);
    let report = output_report(&dir.check(&[]), 0);
    assert_report(&report, [3, 0, 0, 0, 0]);
    assert_matched(&report["probes"][0], "weak", 200, WEAK_RULES);
    assert_matched(&report["probes"][1], "hard", 200, &[]);
    assert_matched(&report["probes"][2], "redirect", 302, &[]);
    lab.assert_requests(&[WEAK_PATH, HARD_PATH, REDIRECT_PATH]);
    destination.assert_requests(&[]);
    assert_eq!(dir.read(SOURCE), bytes);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
}

#[test]
fn mismatch_partial_and_transport_error_are_distinct_and_remaining_probes_still_run() {
    let lab = Lab::new(&[
        (WEAK_PATH, Some(response(200, WEAK_FIELDS))),
        (PARTIAL_PATH, Some(response(200, PARTIAL_FIELDS))),
        (DROP_PATH, None),
        (HARD_PATH, Some(response(200, SAFE_CONTROL_FIELDS))),
    ]);
    let dir = Fixture::new();
    let value = manifest(vec![
        probe(
            "wrong",
            lab.port,
            WEAK_PATH,
            201,
            &["hsts.absent", "doc.referrer-default"],
        ),
        probe(
            "partial",
            lab.port,
            PARTIAL_PATH,
            200,
            &["doc.type-unknown"],
        ),
        probe("aborted", lab.port, DROP_PATH, 200, &["hsts.absent"]),
        probe("hard", lab.port, HARD_PATH, 200, &[]),
    ]);
    dir.put_json(SOURCE, &value);
    let report = output_report(&dir.check(&[]), 1);
    assert_report(&report, [1, 1, 1, 1, 0]);
    let wrong = &report["probes"][0];
    assert_eq!(wrong["id"], "wrong");
    assert_eq!(wrong["state"], "mismatched");
    assert_eq!(wrong["matches"], false);
    assert_eq!(wrong["status"], 200);
    assert_eq!(wrong["expected_status"], 201);
    assert!(wrong["elapsed_ms"].is_u64());
    assert_eq!(
        wrong["expected_rules"],
        json!(["doc.referrer-default", "hsts.absent"])
    );
    assert_eq!(wrong["observed_rules"], json!(WEAK_RULES));
    assert_eq!(wrong["missing_rules"], json!(["doc.referrer-default"]));
    let unexpected = WEAK_RULES
        .iter()
        .filter(|id| **id != "hsts.absent")
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(wrong["unexpected_rules"], json!(unexpected));
    let partial = &report["probes"][1];
    assert_eq!(partial["id"], "partial");
    assert_eq!(partial["state"], "partial");
    assert_eq!(partial["matches"], true);
    assert_eq!(partial["status"], 200);
    assert_eq!(partial["expected_status"], 200);
    assert!(partial["elapsed_ms"].is_u64());
    assert_eq!(partial["expected_rules"], json!(["doc.type-unknown"]));
    assert_eq!(partial["observed_rules"], json!(["doc.type-unknown"]));
    assert_eq!(partial["missing_rules"], json!([]));
    assert_eq!(partial["unexpected_rules"], json!([]));
    assert!(
        partial["note"]
            .as_str()
            .unwrap()
            .contains("coverage is incomplete")
    );
    let error = &report["probes"][2];
    assert_eq!(error["id"], "aborted");
    assert_eq!(error["state"], "error");
    for field in ["status", "elapsed_ms", "matches"] {
        assert_eq!(error[field], Value::Null);
    }
    assert_eq!(error["expected_status"], 200);
    assert_eq!(error["expected_rules"], json!(["hsts.absent"]));
    for field in ["observed_rules", "missing_rules", "unexpected_rules"] {
        assert_eq!(error[field], json!([]));
    }
    assert!(
        error["note"]
            .as_str()
            .unwrap()
            .contains("expectations were not assessed")
    );
    assert_matched(&report["probes"][3], "hard", 200, &[]);
    lab.assert_requests(&[WEAK_PATH, PARTIAL_PATH, DROP_PATH, HARD_PATH]);
}

#[test]
fn matching_but_incomplete_expectation_alone_exits_one_and_exports_partial_report() {
    let lab = Lab::new(&[(PARTIAL_PATH, Some(response(200, PARTIAL_FIELDS)))]);
    let dir = Fixture::new();
    dir.put_json(
        SOURCE,
        &manifest(vec![probe(
            "partial",
            lab.port,
            PARTIAL_PATH,
            200,
            &["doc.type-unknown"],
        )]),
    );
    let output = dir.check(&["--output", DEST]);
    no_raw(&output.stdout);
    no_raw(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let exported = dir.read(DEST);
    no_raw(&exported);
    assert_eq!(exported.last(), Some(&b'\n'));
    let report: Value = serde_json::from_slice(&exported).unwrap();
    assert_report(&report, [0, 0, 1, 0, 0]);
    let row = &report["probes"][0];
    assert_eq!(row["id"], "partial");
    assert_eq!(row["state"], "partial");
    assert_eq!(row["matches"], true);
    assert_eq!(row["observed_rules"], json!(["doc.type-unknown"]));
    assert_eq!(row["missing_rules"], json!([]));
    assert_eq!(row["unexpected_rules"], json!([]));
    lab.assert_requests(&[PARTIAL_PATH]);
}

#[test]
fn invalid_authorization_manifest_and_options_make_zero_connections() {
    let lab = Lab::new(&[(HARD_PATH, Some(response(200, SAFE_CONTROL_FIELDS)))]);
    let dir = Fixture::new();
    let valid = probe("hard", lab.port, HARD_PATH, 200, &[]);
    let baseline = manifest(vec![valid.clone()]);
    dir.put_json(SOURCE, &baseline);
    let help = dir.run(&["--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--i-own-target"));
    for args in [
        vec!["--manifest", SOURCE],
        vec!["--i-own-target"],
        vec!["--i-own-target", "--manifest"],
        vec!["--i-own-target", "--manifest", SOURCE, "--i-own-target"],
        vec!["--i-own-target", "--manifest", SOURCE, "--manifest", SOURCE],
        vec!["--i-own-target", "--manifest", SOURCE, "--get"],
        vec!["--i-own-target", "--manifest", SOURCE, "MALFORMED_CANARY"],
        vec!["--i-own-target", "--manifest", SOURCE, "--output"],
        vec!["--i-own-target", "--manifest", "MALFORMED_CANARY.json"],
    ] {
        rejected(&dir.run(&args), 2);
    }
    let mut invalid_documents = vec![
        manifest(vec![]),
        manifest(
            (0..5)
                .map(|i| probe(&format!("p{i}"), lab.port, &format!("/p{i}"), 200, &[]))
                .collect(),
        ),
    ];
    for (field, bad) in [
        ("schema", json!(2)),
        ("case_id", json!("bad/MALFORMED_CANARY")),
        ("extra", json!("SECRET_CANARY")),
        ("probes", json!({})),
    ] {
        let mut value = baseline.clone();
        value[field] = bad;
        invalid_documents.push(value);
    }
    // Validate the entire manifest before *any* connection. Each malformed
    // second row follows a valid first row, so per-row admission would fail
    // this zero-connection assertion.
    let mut invalid_probes = Vec::new();
    for bad_path in [
        "",
        "relative",
        "//MALFORMED_CANARY",
        "/a/../b",
        "/a/./b",
        "/a?MALFORMED_CANARY",
        "/a#MALFORMED_CANARY",
        "/a%20b",
        "/a\\b",
        "/a:b",
        "/a\nMALFORMED_CANARY",
        "/łódź",
        "/a//b",
        "http://127.0.0.1/",
    ] {
        invalid_probes.push(probe("bad", lab.port, bad_path, 200, &[]));
    }
    invalid_probes.push(probe(
        "bad",
        lab.port,
        &format!("/{}", "a".repeat(512)),
        200,
        &[],
    ));
    for (field, bad) in [
        ("id", json!("bad/MALFORMED_CANARY")),
        ("port", json!(0)),
        ("port", json!(65536)),
        ("port", json!("123")),
        ("expected_status", json!(199)),
        ("expected_status", json!(600)),
        ("expected_status", json!("200")),
        ("expected_rules", json!(["browser.mixed-content"])),
        ("expected_rules", json!(["MALFORMED_CANARY"])),
        ("expected_rules", json!(["hsts.absent", "hsts.absent"])),
        ("expected_rules", json!(vec!["hsts.absent"; 33])),
        ("host", json!("127.0.0.1")),
        ("method", json!("GET")),
    ] {
        let mut row = probe("bad", lab.port, "/bad", 200, &[]);
        row[field] = bad;
        invalid_probes.push(row);
    }
    let mut missing = probe("bad", lab.port, "/bad", 200, &[]);
    missing.as_object_mut().unwrap().remove("expected_status");
    invalid_probes.push(missing);
    invalid_probes.push(probe("hard", lab.port, "/different", 200, &[])); // duplicate id
    invalid_probes.push(probe("different", lab.port, HARD_PATH, 200, &[])); // duplicate endpoint
    for bad in invalid_probes {
        invalid_documents.push(manifest(vec![valid.clone(), bad]));
    }
    for value in invalid_documents {
        dir.put_json(SOURCE, &value);
        rejected(&dir.check(&["--output", DEST]), 2);
        assert!(!dir.0.join(DEST).exists());
    }
    for malformed in [
        format!(
            "{{\"schema\":1,\"schema\":1,\"case_id\":\"{CASE}\",\"probes\":[{}]}}",
            valid
        ),
        format!(
            "{{\"schema\":1,\"case_id\":\"{CASE}\",\"probes\":[{{\"id\":\"hard\",\"id\":\"hard\",\"port\":{},\"path\":\"{HARD_PATH}\",\"expected_status\":200,\"expected_rules\":[]}}]}}",
            lab.port
        ),
        format!("{baseline}{{}}"),
        "{MALFORMED_CANARY".into(),
        format!("\u{feff}\u{feff}{baseline}"),
    ] {
        dir.put(SOURCE, malformed);
        rejected(&dir.check(&["--output", DEST]), 2);
        assert!(!dir.0.join(DEST).exists());
    }
    let mut oversized = serde_json::to_vec(&baseline).unwrap();
    oversized.resize(32 * 1024 + 1, b' ');
    dir.put(SOURCE, oversized);
    rejected(&dir.check(&["--output", DEST]), 2);
    assert!(!dir.0.join(DEST).exists());
    lab.assert_requests(&[]);
}

#[test]
fn output_preflight_refuses_existing_file_and_alias_before_any_request() {
    let lab = Lab::new(&[(HARD_PATH, Some(response(200, SAFE_CONTROL_FIELDS)))]);
    let dir = Fixture::new();
    let value = manifest(vec![probe("hard", lab.port, HARD_PATH, 200, &[])]);
    dir.put_json(SOURCE, &value);
    let input = dir.read(SOURCE);
    dir.put(DEST, "pre-existing output must not change");
    let original = dir.read(DEST);
    rejected(&dir.check(&["--output", DEST]), 1);
    rejected(&dir.check(&["--output", SOURCE]), 1);
    rejected(
        &dir.check(&["--output", "PATH_CANARY-missing-parent/result.json"]),
        1,
    );
    assert_eq!(dir.read(SOURCE), input);
    assert_eq!(dir.read(DEST), original);
    lab.assert_requests(&[]);
    // A genuinely new path is admitted, then exclusive creation succeeds.
    let output = dir.check(&["--output", "new.json"]);
    no_raw(&output.stdout);
    no_raw(&output.stderr);
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    let exported = dir.read("new.json");
    no_raw(&exported);
    assert_eq!(exported.last(), Some(&b'\n'));
    let report: Value = serde_json::from_slice(&exported).unwrap();
    assert_report(&report, [1, 0, 0, 0, 0]);
    assert_matched(&report["probes"][0], "hard", 200, &[]);
    rejected(&dir.check(&["--output", "new.json"]), 1);
    assert_eq!(dir.read("new.json"), exported);
    lab.assert_requests(&[HARD_PATH]);
}
