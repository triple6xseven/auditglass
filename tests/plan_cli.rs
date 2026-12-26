//! Independent black-box tests for the shipped offline Plan and MCP CLI.
//! All artifacts are local, synthetic, and in an isolated temporary directory.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, Read, Write},
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        loop {
            let path = env::temp_dir().join(format!(
                "auditglass-plan-{}-{}",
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

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_auditglass"));
        cmd.current_dir(&self.0);
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command()
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("start auditglass")
    }

    /// Keep a malformed adapter from hanging the suite after EOF; use concurrent
    /// readers, so an unexpectedly verbose error cannot block on a full pipe.
    fn mcp(&self, requests: &str) -> Output {
        let mut child = self
            .command()
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start MCP CLI");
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
        {
            let mut stdin = child.stdin.take().unwrap();
            if let Err(error) = stdin.write_all(requests.as_bytes()) {
                // Transport may intentionally close early on an oversized line.
                assert_eq!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe,
                    "write newline messages"
                );
            }
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("MCP CLI did not terminate on stdin EOF");
            }
            thread::sleep(Duration::from_millis(10));
        };
        Output {
            status,
            stdout: out_thread.join().unwrap(),
            stderr: err_thread.join().unwrap(),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const HEADER_NAME: &str = "private-path-canary.txt";
const HEADERS: &str = concat!(
    "HTTP/1.1 200 OK\r\n",
    "Content-Type: text/html; charset=utf-8\r\n",
    "Set-Cookie: cookie-name-canary=COOKIE_VALUE_CANARY; Path=/\r\n",
    "Authorization: Bearer AUTH_CANARY\r\n\r\n",
);
const BROWSER: &str = r#"{"secure_context":true,"mixed_content_count":0,"third_party_script_count":1,"insecure_form_count":0,"password_form_count":0,"uses_third_party_cookies":null}"#;
const INDICATORS: &str = "indicator-canary.example\nINDICATOR-CANARY.example.\n192.0.2.9\n";
const ADVISORIES: &str = r#"{"components":[{"name":"component-canary","version":"1.0.0"}],"advisories":[{"id":"CVE-2026-1234","name":"component-canary","version":"1.0.0","severity":"medium"}]}"#;
const SOURCE: &str = "cursor.execute('SELECT ? PYTHON_CANARY', (value,))\n";
const METADATA: &str = concat!(
    "id,codes,date_published,verified,title,file\n",
    "73,CVE-2026-1234,2026-01-02,1,METADATA_TITLE_CANARY,METADATA_PATH_CANARY\n",
);
const ASSETS: &str = r#"{"schema":1,"case_id":"qa-plan","observations":[{"asset":"asset-canary","port":443,"transport":"tcp","product":"product-canary","version":"1.0","observed_at":1760000000}]}"#;

const CANARIES: &[&str] = &[
    HEADER_NAME,
    "cookie-name-canary",
    "COOKIE_VALUE_CANARY",
    "AUTH_CANARY",
    "indicator-canary.example",
    "component-canary",
    "PYTHON_CANARY",
    "METADATA_TITLE_CANARY",
    "METADATA_PATH_CANARY",
    "asset-canary",
    "product-canary",
    "MALFORMED_CANARY",
    "EXCLUDED_PATH_CANARY",
    "RPC_CANARY",
];

fn no_raw(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        for marker in CANARIES {
            assert!(
                !text.contains(marker),
                "output leaked synthetic raw evidence: {marker}"
            );
        }
    }
}

const ORDER: [&str; 7] = [
    "headers",
    "browser",
    "indicators",
    "advisories",
    "sql-source",
    "cve-references",
    "assets",
];

fn decode(output: &Output) -> Value {
    no_raw(output);
    assert!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.last(), Some(&b'\n'));
    let result: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(result["schema"], 1);
    let steps = result["steps"].as_array().expect("plan steps");
    assert_eq!(steps.len(), ORDER.len());
    let mut counts = [0; 5];
    for (step, id) in steps.iter().zip(ORDER) {
        assert_eq!(step["id"], id);
        let status = step["status"].as_str().expect("step status");
        let index = ["completed", "missing", "failed", "excluded", "cancelled"]
            .iter()
            .position(|v| *v == status)
            .expect("known terminal status");
        counts[index] += 1;
        if status == "completed" {
            // Independent witness: result digest is of emitted sanitized JSON
            // (compact, sorted object keys), not the bytes of a raw input file.
            assert!(!step["evidence"].is_null());
            let bytes = serde_json::to_vec(&step["evidence"]).unwrap();
            assert_eq!(
                step["result_sha256"],
                format!("{:x}", Sha256::digest(&bytes))
            );
        } else {
            assert!(step["evidence"].is_null(), "noncompleted evidence leaked");
            assert!(step["result_sha256"].is_null());
            assert_eq!(step["observation_count"], 0);
        }
    }
    for (field, count) in ["completed", "missing", "failed", "excluded", "cancelled"]
        .into_iter()
        .zip(counts)
    {
        assert_eq!(result[field], count, "incorrect count for {field}");
    }
    result
}

fn step<'a>(plan: &'a Value, id: &str) -> &'a Value {
    plan["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == id)
        .unwrap()
}

fn fill(dir: &Fixture) {
    dir.put(HEADER_NAME, HEADERS);
    dir.put("browser.json", BROWSER);
    dir.put("indicators.txt", INDICATORS);
    dir.put("advisories.json", ADVISORIES);
    dir.put("source.py", SOURCE);
    dir.put("metadata.csv", METADATA);
    dir.put("assets.json", ASSETS);
}

const FULL: [&str; 21] = [
    "plan",
    "--case",
    "qa-plan",
    "--profile",
    "full",
    "--headers",
    HEADER_NAME,
    "--browser",
    "browser.json",
    "--indicators",
    "indicators.txt",
    "--advisories",
    "advisories.json",
    "--source",
    "source.py",
    "--metadata",
    "metadata.csv",
    "--cves",
    "CVE-2026-1234,CVE-2026-9999",
    "--assets",
    "assets.json",
];

#[test]
fn full_plan_has_seven_deterministic_sanitized_evidence_steps_and_exact_hashes() {
    let dir = Fixture::new();
    fill(&dir);
    let first = dir.run(&FULL);
    let second = dir.run(&FULL);
    let plan = decode(&first);
    assert_eq!(plan, decode(&second));
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(plan["case_id"], "qa-plan");
    assert_eq!(plan["profile"], "full");
    assert_eq!(plan["completed"], 7);
    for id in ["missing", "failed", "excluded", "cancelled"] {
        assert_eq!(plan[id], 0);
    }
    for id in ["headers", "browser", "advisories"] {
        let findings = step(&plan, id)["evidence"]["findings"].as_array().unwrap();
        assert!(
            !findings.is_empty(),
            "{id} fixture should produce observations"
        );
        assert_eq!(step(&plan, id)["observation_count"], findings.len());
    }
    let indicator = step(&plan, "indicators");
    assert_eq!(
        indicator["evidence"],
        json!({"schema":1,"unique_indicators":2})
    );
    assert_eq!(indicator["observation_count"], 2);
    let source = &step(&plan, "sql-source")["evidence"];
    assert_eq!(source["parse_complete"], true);
    assert_eq!(source["inspected_calls"], 1);
    assert_eq!(source["observations"].as_array().unwrap().len(), 1);
    let references = &step(&plan, "cve-references")["evidence"];
    assert_eq!(references["rows"], 1);
    assert_eq!(
        references["matches"],
        json!([
            {"cve":"CVE-2026-1234","references":1,"verified_marked":1,"last_published":"2026-01-02"},
            {"cve":"CVE-2026-9999","references":0,"verified_marked":0,"last_published":null}
        ])
    );
    assert_eq!(
        step(&plan, "assets")["evidence"],
        json!({
            "schema":1,"case_id":"qa-plan","assets":1,"services":1,"ports":1,"transports":1
        })
    );
    assert_eq!(
        fs::read_dir(&dir.0).unwrap().count(),
        7,
        "plan wrote extra files"
    );
}

#[test]
fn profile_excludes_unavailable_local_paths_without_reporting_them_as_failure() {
    let dir = Fixture::new();
    dir.put(HEADER_NAME, HEADERS);
    dir.put("malformed.json", r#"{"unexpected":"MALFORMED_CANARY"}"#);
    let base = [
        "plan",
        "--case",
        "qa-plan",
        "--profile",
        "web",
        "--headers",
        HEADER_NAME,
        "--browser",
        "malformed.json",
    ];
    let without_excluded = dir.run(&base);
    let mut with_excluded_args = base.to_vec();
    // Only nonexistent and local-directory paths; never contact a UNC, a
    // service, or a mounted external target to prove absence of I/O.
    with_excluded_args.extend([
        "--source",
        "EXCLUDED_PATH_CANARY.py",
        "--metadata",
        ".",
        "--assets",
        "EXCLUDED_PATH_CANARY.json",
        "--advisories",
        ".",
    ]);
    let with_excluded = dir.run(&with_excluded_args);
    let plan = decode(&with_excluded);
    assert_eq!(plan, decode(&without_excluded));
    assert_eq!(with_excluded.stdout, without_excluded.stdout);
    assert_eq!(plan["completed"], 1);
    assert_eq!(plan["failed"], 1);
    assert_eq!(plan["missing"], 1);
    assert_eq!(plan["excluded"], 4);
    assert_eq!(step(&plan, "headers")["status"], "completed");
    assert_eq!(step(&plan, "browser")["status"], "failed");
    assert_eq!(step(&plan, "indicators")["status"], "missing");
    for id in ["advisories", "sql-source", "cve-references", "assets"] {
        assert_eq!(step(&plan, id)["status"], "excluded");
    }
    // Same missing path selected now must produce Failed, not Missing.
    let code = decode(&dir.run(&[
        "plan",
        "--case",
        "qa-plan",
        "--profile",
        "code",
        "--source",
        "EXCLUDED_PATH_CANARY.py",
    ]));
    assert_eq!(step(&code, "sql-source")["status"], "failed");
    assert_eq!(code["missing"], 2);
    assert_eq!(code["excluded"], 4);
}

#[test]
fn missing_explicit_cves_and_invalid_indicator_lines_are_not_empty_successes() {
    let dir = Fixture::new();
    dir.put("metadata.csv", METADATA);
    dir.put(
        "indicators.txt",
        "indicator-canary.example\nMALFORMED_CANARY://bad\n",
    );
    let result = decode(&dir.run(&[
        "plan",
        "--case",
        "qa-plan",
        "--profile",
        "inventory",
        "--metadata",
        "metadata.csv",
        "--indicators",
        "indicators.txt",
    ]));
    assert_eq!(step(&result, "cve-references")["status"], "missing");
    assert_eq!(step(&result, "indicators")["status"], "failed");
    assert_eq!(result["completed"], 0);
    assert_eq!(result["missing"], 3);
    assert_eq!(result["failed"], 1);
    assert_eq!(result["excluded"], 3);
    // An explicitly empty, valid indicator input is assessed rather than
    // missing; its zero observation count still carries evidence and a hash.
    dir.put("empty.txt", "\r\n \t\n");
    let empty = decode(&dir.run(&[
        "plan",
        "--case",
        "qa-plan",
        "--profile",
        "web",
        "--indicators",
        "empty.txt",
    ]));
    assert_eq!(step(&empty, "indicators")["status"], "completed");
    assert_eq!(
        step(&empty, "indicators")["evidence"],
        json!({"schema":1,"unique_indicators":0})
    );
    assert_eq!(empty["completed"], 1);
    assert_eq!(empty["missing"], 2);
}

#[test]
fn plan_output_is_create_new_only_and_invalid_cli_has_no_partial_report() {
    let dir = Fixture::new();
    fill(&dir);
    let expected = dir.run(&FULL);
    decode(&expected);
    let mut save = FULL.to_vec();
    save.extend(["--output", "new.json"]);
    let created = dir.run(&save);
    no_raw(&created);
    assert!(created.status.success());
    assert!(created.stdout.is_empty());
    assert_eq!(dir.read("new.json"), expected.stdout);
    let failed = dir.run(&save);
    no_raw(&failed);
    assert!(!failed.status.success());
    assert!(failed.stdout.is_empty());
    assert_eq!(dir.read("new.json"), expected.stdout);
    let before = dir.read(HEADER_NAME);
    let mut alias = FULL.to_vec();
    alias.extend(["--output", HEADER_NAME]);
    let alias = dir.run(&alias);
    no_raw(&alias);
    assert!(!alias.status.success());
    assert_eq!(dir.read(HEADER_NAME), before);

    for invalid in [
        &["plan", "--case", "../MALFORMED_CANARY", "--profile", "web"][..],
        &["plan", "--case", "qa-plan", "--profile", "MALFORMED_CANARY"][..],
        &[
            "plan",
            "--case",
            "qa-plan",
            "--profile",
            "web",
            "--case",
            "another",
        ][..],
        &[
            "plan",
            "--case",
            "qa-plan",
            "--profile",
            "web",
            "--target",
            "MALFORMED_CANARY",
        ][..],
        &["plan", "--case", "qa-plan", "--profile"][..],
    ] {
        let result = dir.run(invalid);
        no_raw(&result);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(!result.stderr.is_empty());
    }
}

fn rpc(id: u32, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}

fn initialization(id: u32, version: &str) -> Value {
    rpc(
        id,
        "initialize",
        json!({"protocolVersion":version,"capabilities":{},"clientInfo":{"name":"offline-fixture","version":"1"}}),
    )
}

fn rpc_lines(output: &Output) -> Vec<Value> {
    no_raw(output);
    assert!(output.status.success(), "MCP adapter unexpectedly exited");
    assert!(output.stderr.is_empty(), "MCP adapter leaked a diagnostic");
    let text = std::str::from_utf8(&output.stdout).expect("UTF-8 MCP stdout");
    assert!(text.ends_with('\n'));
    text.lines()
        .map(|line| {
            let response: Value =
                serde_json::from_str(line).expect("one JSON object per stdout line");
            assert_eq!(response["jsonrpc"], "2.0");
            response
        })
        .collect()
}

fn response(responses: &[Value], id: u32) -> &Value {
    responses
        .iter()
        .find(|response| response["id"] == id)
        .expect("request response")
}

fn tool_value(responses: &[Value], id: u32) -> &Value {
    let result = &response(responses, id)["result"];
    assert_eq!(result["isError"], false);
    let structure = &result["structuredContent"];
    assert!(structure.is_object());
    let content = result["content"].as_array().unwrap();
    assert_eq!(content.len(), 1);
    assert_eq!(content[0]["type"], "text");
    let text: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(&text, structure);
    structure
}

#[test]
fn mcp_cli_negotiates_and_lists_only_compiled_offline_string_review_tools() {
    let dir = Fixture::new();
    let messages = [
        initialization(1, "2025-11-25"),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        rpc(2, "tools/list", json!({})),
        rpc(
            3,
            "tools/call",
            json!({"name":"analyze_headers","arguments":{"headers":HEADERS}}),
        ),
        rpc(
            4,
            "tools/call",
            json!({"name":"summarize_indicators","arguments":{"indicators":INDICATORS}}),
        ),
        rpc(
            5,
            "tools/call",
            json!({"name":"review_python_sql","arguments":{"source":SOURCE}}),
        ),
    ];
    let wire = messages
        .into_iter()
        .map(|message| message.to_string())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let responses = rpc_lines(&dir.mcp(&wire));
    assert_eq!(responses.len(), 5, "notification must not emit a response");
    let initialization = &response(&responses, 1)["result"];
    assert_eq!(initialization["protocolVersion"], "2025-11-25");
    assert_eq!(initialization["serverInfo"]["name"], "auditglass");
    assert_eq!(
        initialization["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        initialization["capabilities"]["tools"]["listChanged"],
        false
    );

    let tools = response(&responses, 2)["result"]["tools"]
        .as_array()
        .unwrap();
    let mut names: Vec<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "analyze_advisories",
            "analyze_browser",
            "analyze_headers",
            "catalog",
            "review_java_sql",
            "review_javascript_sql",
            "review_php_sql",
            "review_python_sql",
            "review_tsx_sql",
            "review_typescript_sql",
            "summarize_indicators",
        ]
    );
    for tool in tools {
        let schema = &tool["inputSchema"];
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        assert_eq!(tool["annotations"]["destructiveHint"], false);
        assert_eq!(tool["annotations"]["openWorldHint"], false);
        let expected = match tool["name"].as_str().unwrap() {
            "analyze_advisories" | "analyze_browser" => Some("inventory"),
            "analyze_headers" => Some("headers"),
            "review_python_sql"
            | "review_java_sql"
            | "review_javascript_sql"
            | "review_php_sql"
            | "review_tsx_sql"
            | "review_typescript_sql" => Some("source"),
            "summarize_indicators" => Some("indicators"),
            "catalog" => None,
            _ => unreachable!(),
        };
        let fields = schema["properties"].as_object();
        assert_eq!(
            fields.map_or(0, |fields| fields.len()),
            usize::from(expected.is_some()),
            "unexpected path/target/command input"
        );
        if let Some(field) = expected {
            assert_eq!(fields.unwrap()[field]["type"], "string");
            assert_eq!(schema["required"], json!([field]));
        }
    }
    let headers = tool_value(&responses, 3);
    assert_eq!(headers["schema"], 1);
    assert!(!headers["findings"].as_array().unwrap().is_empty());
    let indicators = tool_value(&responses, 4);
    assert_eq!(indicators["schema"], 1);
    assert_eq!(indicators["unique"], 2);
    assert_eq!(indicators["domain"], 1);
    assert_eq!(indicators["ip"], 1);
    assert_eq!(indicators["sha256"], 0);
    let source = tool_value(&responses, 5);
    assert_eq!(source["parse_complete"], true);
    assert_eq!(source["inspected_calls"], 1);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn mcp_cli_rejects_unknown_invalid_and_malformed_requests_without_raw_echo() {
    let dir = Fixture::new();
    let messages = [
        initialization(1, "2025-06-18"),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        rpc(2, "RPC_CANARY", json!({})),
        rpc(3, "tools/call", json!({"name":"RPC_CANARY","arguments":{}})),
        rpc(
            4,
            "tools/call",
            json!({"name":"analyze_headers","arguments":{"path":"RPC_CANARY"}}),
        ),
        rpc(
            5,
            "tools/call",
            json!({"name":"analyze_browser","arguments":{"inventory":"RPC_CANARY malformed JSON"}}),
        ),
        json!({"jsonrpc":"1.0","id":6,"method":"tools/list"}),
    ];
    let mut wire = messages
        .into_iter()
        .map(|message| message.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    wire.push_str("\n{RPC_CANARY not JSON\n");
    // Parse failure must not terminate the local adapter or prevent subsequent
    // valid requests from completing.
    wire.push_str(&rpc(7, "tools/list", json!({})).to_string());
    wire.push('\n');
    let responses = rpc_lines(&dir.mcp(&wire));
    assert_eq!(responses.len(), 8);
    assert_eq!(
        response(&responses, 1)["result"]["protocolVersion"],
        "2025-06-18"
    );
    assert_eq!(response(&responses, 2)["error"]["code"], -32601);
    assert_eq!(response(&responses, 3)["error"]["code"], -32602);
    assert_eq!(response(&responses, 4)["error"]["code"], -32602);
    let bad_artifact = &response(&responses, 5)["result"];
    assert_eq!(bad_artifact["isError"], true);
    assert!(bad_artifact["structuredContent"].is_null());
    let mut other_errors: Vec<_> = responses
        .iter()
        .filter_map(|response| response["error"]["code"].as_i64())
        .filter(|code| matches!(code, -32600 | -32700))
        .collect();
    other_errors.sort_unstable();
    assert_eq!(other_errors, [-32700, -32600]);
    assert!(response(&responses, 7)["result"]["tools"].is_array());
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn mcp_cli_closes_oversize_transport_line_without_echoing_input() {
    let dir = Fixture::new();
    let mut wire = String::from("RPC_CANARY ");
    wire.push_str(&"x".repeat(1024 * 1024));
    wire.push('\n');
    let responses = rpc_lines(&dir.mcp(&wire));
    assert_eq!(responses.len(), 1);
    assert!(responses[0]["id"].is_null());
    assert_eq!(responses[0]["error"]["code"], -32700);
    assert_eq!(
        responses[0]["error"]["message"],
        "Message exceeds transport limit"
    );
}
