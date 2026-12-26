//! Black-box tests of the shipped, offline configuration review command.
//! All documents are synthetic and local. No build, cluster, package manager or scan runs.
use serde_json::{Value, json};
use std::{
    env, fs, io,
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
const SOURCE: &str = "проверка-PATH_CANARY.txt";
const DEST: &str = "report.json";
const CANARIES: &[&str] = &[
    "PATH_CANARY",
    "NAME_CANARY",
    "name-canary",
    "SECRET_CANARY",
    "URL_CANARY",
    "url-canary",
    "COMMAND_CANARY",
    "IMAGE_CANARY",
    "image-canary",
    "LABEL_CANARY",
    "MALFORMED_CANARY",
];

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        loop {
            let path = env::temp_dir().join(format!(
                "auditglass-config-{}-{}",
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

    fn put_bom(&self, name: &str, data: &str) -> Vec<u8> {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend(data.as_bytes());
        self.put(name, &bytes);
        bytes
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_auditglass"))
            .args(args)
            .current_dir(&self.0)
            .stdin(Stdio::null())
            .output()
            .expect("start auditglass")
    }

    fn review(&self, format: &str, extra: &[&str]) -> Output {
        let mut args = vec!["config-review", "--format", format, "--input", SOURCE];
        args.extend_from_slice(extra);
        self.run(&args)
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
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
        for marker in CANARIES {
            assert!(
                !text.contains(marker),
                "output leaked synthetic raw evidence: {marker}"
            );
        }
    }
}

fn decode(output: &Output, format: &str) -> Value {
    assert_no_raw(output);
    assert!(
        output.status.success(),
        "{format}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.last(), Some(&b'\n'));
    let result: Value = serde_json::from_slice(&output.stdout).expect("valid configuration JSON");
    assert_eq!(result["schema"], 1);
    assert_eq!(result["format"], format);
    assert_eq!(result.as_object().unwrap().len(), 3);
    let scan = &result["scan"];
    assert_eq!(scan.as_object().unwrap().len(), 3);
    assert!(scan["inspected"].is_u64(), "missing inspected count");
    assert!(scan["unknown"].is_u64(), "missing unknown count");
    let mut previous: Option<(u64, &str)> = None;
    for observation in scan["observations"].as_array().unwrap() {
        assert_eq!(observation.as_object().unwrap().len(), 4);
        assert!(!observation["id"].as_str().unwrap().is_empty());
        assert!(matches!(
            observation["severity"].as_str(),
            Some("info" | "low" | "medium" | "high")
        ));
        assert!(!observation["detail"].as_str().unwrap().is_empty());
        let location = observation["location"].as_u64().unwrap();
        assert!(location > 0);
        let key = (location, observation["id"].as_str().unwrap());
        assert!(previous.is_none_or(|last| last <= key));
        previous = Some(key);
    }
    result["scan"].clone()
}

fn deterministic_fixture(format: &str, source: &str) -> Value {
    let dir = Fixture::new();
    let raw = dir.put_bom(SOURCE, source);
    let first = dir.review(format, &[]);
    let second = dir.review(format, &[]);
    let result = decode(&first, format);
    assert_eq!(decode(&second, format), result);
    assert_eq!(first.stdout, second.stdout, "nondeterministic review");
    assert_eq!(dir.read(SOURCE), raw);
    assert_eq!(
        fs::read_dir(&dir.0).unwrap().count(),
        1,
        "implicit output files"
    );
    result
}

fn rule_rows(scan: &Value, id: &str) -> Vec<Value> {
    scan["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["id"] == id)
        .cloned()
        .collect()
}

fn rejected(output: &Output) {
    assert_no_raw(output);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        output.stdout.is_empty(),
        "partial result escaped a failed review"
    );
    assert!(!output.stderr.is_empty(), "failure lacks static diagnostic");
}

fn assert_rule(scan: &Value, id: &str, severity: &str, location: usize) {
    let rows = rule_rows(scan, id);
    assert!(
        rows.iter()
            .any(|row| row["severity"] == severity && row["location"] == location),
        "missing expected rule {id} ({severity}) at {location}: {scan}"
    );
}

fn npm_fixture() -> Value {
    // Synthetic correctly-shaped SRI strings are metadata, not content validation.
    let sha1 = format!("sha1-{}=", "A".repeat(27));
    let sha512 = format!("sha512-{}==", "A".repeat(86));
    json!({
        "name":"name-canary-root", "version":"1.0.0", "lockfileVersion":3,
        "requires":true,
        "packages":{
            "":{"name":"name-canary-root","version":"1.0.0","hasInstallScript":true},
            "node_modules/name-canary-a":{"version":"1.0.0","resolved":"http://url-canary.example.invalid/a.tgz"},
            "node_modules/name-canary-b":{"version":"2.0.0","resolved":"https://url-canary.example.invalid/b.tgz","integrity":sha1},
            "node_modules/name-canary-c":{"version":"3.0.0","resolved":"https://url-canary.example.invalid/c.tgz","integrity":sha512,"hasInstallScript":true},
            "node_modules/name-canary-d":{"version":"4.0.0","resolved":"git+https://url-canary.example.invalid/repo.git#test"},
            "node_modules/name-canary-e":{"version":"5.0.0","resolved":"file:../PATH_CANARY"},
            "node_modules/name-canary-f":{"resolved":"packages/name-canary","link":true},
            "node_modules/name-canary-g":{"version":"6.0.0","inBundle":true},
            "node_modules/name-canary-h":{"version":"7.0.0"},
            "node_modules/name-canary-i":{"version":"8.0.0","resolved":"https://url-canary.example.invalid/i.tgz","integrity":"SECRET_CANARY"},
            "node_modules/name-canary-j":{"version":"9.0.0","resolved":"https://url-canary.example.invalid/j.tgz","integrity":format!("{sha1} {sha512}")}
        }
    })
}

#[test]
fn npm_reviews_explicit_lock_metadata_not_package_code() {
    let source = npm_fixture().to_string();
    let scan = deterministic_fixture("npm-lock", &source);
    assert_eq!(scan["inspected"], 10);
    assert_eq!(scan["unknown"], 7);
    for (id, severity, location) in [
        ("npm.http_source", "medium", 1),
        ("npm.integrity_missing", "medium", 1),
        ("npm.integrity_sha1", "low", 2),
        ("npm.install_script", "info", 3),
        ("npm.git_source", "info", 4),
        ("npm.local_source", "info", 5),
        ("npm.link_source", "info", 6),
        ("npm.integrity_unrecognized", "info", 9),
    ] {
        assert_rule(&scan, id, severity, location);
    }
    assert_eq!(rule_rows(&scan, "npm.integrity_missing").len(), 1);
    assert_eq!(rule_rows(&scan, "npm.integrity_sha1").len(), 1);
    assert_eq!(rule_rows(&scan, "npm.install_script").len(), 1);
    assert_eq!(scan["observations"].as_array().unwrap().len(), 8);
    // Legacy package-lock v2 also uses the packages table; dependencies elsewhere
    // must not produce additional observations when that table is present.
    let mut version2 = npm_fixture();
    version2["lockfileVersion"] = json!(2);
    version2["dependencies"] =
        json!({"NAME_CANARY":{"resolved":"http://url-canary.example.invalid/ignored.tgz"}});
    assert_eq!(
        deterministic_fixture("npm-lock", &version2.to_string()),
        scan
    );
    // A package object's JSON member order is not evidence or its location.
    let first = r#"{"lockfileVersion":3,"packages":{"node_modules/name-canary-z":{"hasInstallScript":true},"node_modules/name-canary-a":{"resolved":"http://url-canary.example.invalid/a.tgz"}}}"#;
    let second = r#"{"packages":{"node_modules/name-canary-a":{"resolved":"http://url-canary.example.invalid/a.tgz"},"node_modules/name-canary-z":{"hasInstallScript":true}},"lockfileVersion":3}"#;
    let scan = deterministic_fixture("npm-lock", first);
    assert_eq!(deterministic_fixture("npm-lock", second), scan);
    assert_rule(&scan, "npm.http_source", "medium", 1);
    assert_rule(&scan, "npm.install_script", "info", 2);
}

fn cargo_fixture() -> Value {
    json!({
        "version":1,
        "packages":[
            {"name":"name-canary-local","version":"1.0.0","source":null,"manifest_path":"/PATH_CANARY/Cargo.toml","targets":[{"name":"NAME_CANARY","kind":["lib"],"src_path":"/PATH_CANARY/src/lib.rs"}]},
            {"name":"name-canary-registry-http","source":"registry+http://url-canary.example.invalid/index","targets":[{"kind":["custom-build"]}]},
            {"name":"name-canary-git","source":"git+https://url-canary.example.invalid/repo?rev=branch","targets":[]},
            {"name":"name-canary-pinned","source":format!("git+https://url-canary.example.invalid/repo#{}", "a".repeat(40)),"targets":[{"kind":["lib"]}]},
            {"name":"name-canary-registry-https","source":"registry+https://url-canary.example.invalid/index","targets":[]},
            {"name":"name-canary-unknown-source","source":"SECRET_CANARY","targets":[]},
            {"name":"name-canary-no-source"},
            {"name":"name-canary-unknown-target","source":null,"targets":[{"kind":"MALFORMED_CANARY"}]}
        ],
        "workspace_root":"/PATH_CANARY",
        "target_directory":"/PATH_CANARY/target",
        "resolve":{"root":"SECRET_CANARY"}
    })
}

#[test]
fn cargo_reports_declared_cleartext_custom_build_and_git_revision_evidence() {
    let scan = deterministic_fixture("cargo-metadata", &cargo_fixture().to_string());
    assert_eq!(scan["inspected"], 8);
    assert_eq!(scan["unknown"], 4);
    for (id, severity, location) in [
        ("cargo.cleartext-source", "medium", 2),
        ("cargo.build-script", "info", 2),
        ("cargo.git-revision-unknown", "low", 3),
    ] {
        assert_rule(&scan, id, severity, location);
    }
    assert_eq!(scan["observations"].as_array().unwrap().len(), 3);
}

#[test]
fn json_admission_and_output_options_fail_closed() {
    let dir = Fixture::new();
    for (format, source) in [
        ("npm-lock", r#"{"lockfileVersion":1,"packages":{}}"#),
        ("npm-lock", r#"{"lockfileVersion":3,"packages":[]}"#),
        (
            "npm-lock",
            r#"{"lockfileVersion":3,"packages":{"node_modules/x":{"integrity":true}}}"#,
        ),
        (
            "npm-lock",
            r#"{"lockfileVersion":3,"packages":{},"packages":{}}"#,
        ),
        ("cargo-metadata", r#"{"version":2,"packages":[]}"#),
        ("cargo-metadata", r#"{"version":"1","packages":[]}"#),
        (
            "cargo-metadata",
            r#"{"version":1,"packages":["MALFORMED_CANARY"]}"#,
        ),
        (
            "cargo-metadata",
            r#"{"version":1,"packages":[{"name":"NAME_CANARY","source":null,"source":null}]}"#,
        ),
        ("cargo-metadata", r#"{"version":1,"packages":[]}{}"#),
        (
            "kubernetes",
            r#"{"apiVersion":"v1","apiVersion":"v1","kind":"Pod","spec":{"containers":[]}}"#,
        ),
        ("kubernetes", r#"{MALFORMED_CANARY"#),
    ] {
        dir.put(SOURCE, source);
        rejected(&dir.review(format, &["--output", DEST]));
        assert!(!dir.0.join(DEST).exists());
    }
    dir.put(SOURCE, vec![b'X'; 4 * 1024 * 1024 + 1]);
    for format in ["dockerfile", "kubernetes", "npm-lock", "cargo-metadata"] {
        rejected(&dir.review(format, &["--output", DEST]));
        assert!(!dir.0.join(DEST).exists());
    }
    dir.put(SOURCE, [0xff]);
    rejected(&dir.review("dockerfile", &["--output", DEST]));
    assert!(!dir.0.join(DEST).exists());
    for (format, source) in [
        ("dockerfile", "\u{feff}\u{feff}FROM scratch\nUSER 1000\n"),
        (
            "cargo-metadata",
            "\u{feff}\u{feff}{\"version\":1,\"packages\":[]}",
        ),
    ] {
        dir.put(SOURCE, source);
        rejected(&dir.review(format, &["--output", DEST]));
        assert!(!dir.0.join(DEST).exists());
    }
    dir.put(SOURCE, npm_fixture().to_string());
    rejected(&dir.review("MALFORMED_CANARY", &["--output", DEST]));
    rejected(&dir.review("npm-lock", &["--format", "cargo-metadata"]));
    rejected(&dir.run(&[
        "config-review",
        "--format",
        "npm-lock",
        "--input",
        "MALFORMED_CANARY.json",
    ]));
    rejected(&dir.run(&["config-review", "--format", "npm-lock"]));
    assert!(!dir.0.join(DEST).exists());
}

#[test]
fn config_review_creates_new_outputs_and_preserves_input_alias() {
    let dir = Fixture::new();
    let raw = dir.put_bom(SOURCE, &npm_fixture().to_string());
    let expected = dir.review("npm-lock", &[]);
    let _ = decode(&expected, "npm-lock");
    let created = dir.review("npm-lock", &["--output", DEST]);
    assert_no_raw(&created);
    assert!(created.status.success());
    assert!(created.stdout.is_empty());
    assert_eq!(dir.read(DEST), expected.stdout);

    for destination in [DEST, SOURCE] {
        let output = dir.review("npm-lock", &["--output", destination]);
        assert_no_raw(&output);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
    assert_eq!(dir.read(DEST), expected.stdout);
    assert_eq!(dir.read(SOURCE), raw);
}

#[test]
fn dockerfile_distinguishes_literal_final_user_and_base_from_builder_user() {
    // These are inert instruction lines, never executed.
    let source = "# NAME_CANARY\r\nFROM image-canary.invalid/base:3.20 AS build\r\nUSER root\r\nFROM scratch\r\nCOPY --from=build /PATH_CANARY /PATH_CANARY\r\nUSER 1000\r\n";
    let scan = deterministic_fixture("dockerfile", source);
    assert_eq!(scan["inspected"], 5);
    assert_eq!(scan["unknown"], 0);
    assert_rule(&scan, "dockerfile.base-unpinned", "low", 2);
    assert_eq!(scan["observations"].as_array().unwrap().len(), 1);

    let source = "FROM image-canary.invalid/base\nADD http://url-canary.example.invalid/PATH_CANARY /PATH_CANARY\nUSER 0:2000\n";
    let scan = deterministic_fixture("dockerfile", source);
    assert_eq!(scan["inspected"], 3);
    assert_rule(&scan, "dockerfile.base-unpinned", "low", 1);
    assert_rule(&scan, "dockerfile.add-plain-http", "medium", 2);
    assert_rule(&scan, "dockerfile.add-unverified-remote", "low", 2);
    assert_rule(&scan, "dockerfile.root-user", "medium", 3);
    assert_eq!(scan["observations"].as_array().unwrap().len(), 4);

    let source = format!(
        "FROM image-canary.invalid/base@sha256:{} AS build\nUSER 1001\nFROM build\nCOPY --from=build /PATH_CANARY /PATH_CANARY\n",
        "a".repeat(64)
    );
    let scan = deterministic_fixture("dockerfile", &source);
    assert_eq!(scan["inspected"], 4);
    assert_eq!(scan["unknown"], 0);
    assert_eq!(scan["observations"], json!([]));

    let source = format!(
        "FROM scratch AS base\nUSER root\nFROM base\nADD --checksum=sha256:{} https://url-canary.example.invalid/path /PATH_CANARY\nADD --checksum=sha256:{} http://url-canary.example.invalid/path /PATH_CANARY\n",
        "a".repeat(64),
        "b".repeat(64)
    );
    let scan = deterministic_fixture("dockerfile", &source);
    assert_eq!(scan["inspected"], 5);
    assert_rule(&scan, "dockerfile.root-user", "medium", 2);
    assert_rule(&scan, "dockerfile.add-plain-http", "medium", 5);
    assert!(rule_rows(&scan, "dockerfile.add-unverified-remote").is_empty());
    assert_eq!(scan["observations"].as_array().unwrap().len(), 2);
}

#[test]
fn dockerfile_reports_missing_and_dynamic_controls_as_unknown_not_root() {
    let scan = deterministic_fixture("dockerfile", "FROM scratch\n# USER root\n");
    assert_eq!(scan["inspected"], 1);
    assert!(scan["unknown"].as_u64().unwrap() > 0);
    assert_rule(&scan, "dockerfile.user-inherited-unknown", "info", 1);
    assert!(rule_rows(&scan, "dockerfile.root-user").is_empty());

    let source = "ARG IMAGE_CANARY\nFROM ${IMAGE_CANARY}\nARG NAME_CANARY\nUSER $NAME_CANARY\n";
    let scan = deterministic_fixture("dockerfile", source);
    assert_eq!(scan["inspected"], 4);
    assert_rule(&scan, "dockerfile.base-variable-unknown", "info", 2);
    assert_rule(&scan, "dockerfile.user-variable-unknown", "info", 4);
    assert!(scan["unknown"].as_u64().unwrap() >= 2);
    assert!(rule_rows(&scan, "dockerfile.root-user").is_empty());
    assert!(rule_rows(&scan, "dockerfile.base-unpinned").is_empty());
}

fn kubernetes_fixture() -> Value {
    json!({
        "apiVersion":"v1","kind":"List","items":[
            {
                "apiVersion":"apps/v1","kind":"Deployment",
                "metadata":{"name":"name-canary-deploy","labels":{"k":"LABEL_CANARY"}},
                "spec":{"replicas":1,"selector":{"matchLabels":{"k":"LABEL_CANARY"}},"template":{
                    "metadata":{"labels":{"k":"LABEL_CANARY"}},
                    "spec":{
                        "hostNetwork":true,"hostPID":true,
                        "securityContext":{"runAsUser":1000,"runAsNonRoot":true},
                        "volumes":[
                            {"name":"name-canary-host","hostPath":{"path":"/PATH_CANARY/host"}},
                            {"name":"name-canary-unused","hostPath":{"path":"/PATH_CANARY/unused"}}
                        ],
                        "containers":[{
                            "name":"name-canary-container","image":"image-canary.invalid/container:dev",
                            "securityContext":{"privileged":true,"runAsUser":0,"runAsNonRoot":false,"allowPrivilegeEscalation":true},
                            "volumeMounts":[{"name":"name-canary-host","mountPath":"/PATH_CANARY/data"}],
                            "env":[{"name":"NAME_CANARY_TOKEN","value":"SECRET_CANARY"}],
                            "command":["COMMAND_CANARY"]
                        }],
                        "initContainers":[{
                            "name":"name-canary-init","image":format!("image-canary.invalid/init@sha256:{}", "a".repeat(64)),
                            "securityContext":{"privileged":false,"allowPrivilegeEscalation":false}
                        }]
                    }
                }}
            },
            {
                "apiVersion":"v1","kind":"Pod","metadata":{"name":"name-canary-pod"},
                "spec":{"containers":[{"name":"name-canary-pod-container","image":format!("image-canary.invalid/pod@sha256:{}", "b".repeat(64))}]}
            },
            {"apiVersion":"v1","kind":"Secret","metadata":{"name":"name-canary-secret"},"data":{"key":"SECRET_CANARY"}}
        ]
    })
}

#[test]
fn kubernetes_observes_explicit_effective_controls_and_counts_unresolved_workload_coverage() {
    let scan = deterministic_fixture("kubernetes", &kubernetes_fixture().to_string());
    assert_eq!(scan["inspected"], 2);
    assert_eq!(scan["unknown"], 2);
    for (id, severity) in [
        ("kubernetes.privileged", "high"),
        ("kubernetes.host-network", "medium"),
        ("kubernetes.host-pid", "high"),
        ("kubernetes.root-user", "medium"),
        ("kubernetes.non-root-disabled", "low"),
        ("kubernetes.privilege-escalation", "medium"),
        ("kubernetes.host-path", "high"),
        ("kubernetes.image-unpinned", "low"),
    ] {
        assert_rule(&scan, id, severity, 1);
        assert_eq!(rule_rows(&scan, id).len(), 1);
    }
    assert_eq!(scan["observations"].as_array().unwrap().len(), 8);
    let mut reordered = kubernetes_fixture();
    reordered["items"].as_array_mut().unwrap().rotate_right(1);
    // Unsupported objects remain in the original manifest index; their
    // fields are not interpreted as pod evidence or considered valid zeroes.
    let shifted = deterministic_fixture("kubernetes", &reordered.to_string());
    assert_eq!(shifted["inspected"], scan["inspected"]);
    assert_eq!(shifted["unknown"], scan["unknown"]);
    assert_rule(&shifted, "kubernetes.privileged", "high", 2);
    assert_eq!(shifted["observations"].as_array().unwrap().len(), 8);

    // Container overrides must operate independently. Pod root controls are
    // inherited when absent, overridden explicitly when present.
    let safe = json!({
        "apiVersion":"v1","kind":"Pod",
        "metadata":{"name":"name-canary-safe"},
        "spec":{
            "securityContext":{"runAsUser":0,"runAsNonRoot":false},
            "containers":[{"name":"name-canary-app","image":format!("image-canary.invalid/app@sha256:{}", "a".repeat(64)),
                "securityContext":{"runAsUser":1001,"runAsNonRoot":true,"privileged":false,"allowPrivilegeEscalation":false}}],
            "volumes":[{"name":"name-canary-unused","hostPath":{"path":"/PATH_CANARY"}}]
        }
    });
    let scan = deterministic_fixture("kubernetes", &safe.to_string());
    assert_eq!(scan["inspected"], 1);
    assert_eq!(scan["unknown"], 0);
    assert_eq!(scan["observations"], json!([]));
}

#[test]
fn malformed_controls_and_unsupported_dockerfile_syntax_do_not_produce_partial_review() {
    let dir = Fixture::new();
    let mut kube = kubernetes_fixture();
    kube["items"][0]["spec"]["template"]["spec"]["containers"][0]["securityContext"]["privileged"] =
        json!("MALFORMED_CANARY");
    dir.put(SOURCE, kube.to_string());
    rejected(&dir.review("kubernetes", &["--output", DEST]));
    assert!(!dir.0.join(DEST).exists());
    dir.put(
        SOURCE,
        "FROM scratch\nRUN <<EOF\nCOMMAND_CANARY\nEOF\nUSER 1000\n",
    );
    rejected(&dir.review("dockerfile", &["--output", DEST]));
    assert!(!dir.0.join(DEST).exists());
}

#[test]
fn inclusive_byte_limit_does_not_accept_a_truncated_valid_prefix() {
    let dir = Fixture::new();
    let mut source = br#"{"version":1,"packages":[]}"#.to_vec();
    source.resize(4 * 1024 * 1024, b' ');
    dir.put(SOURCE, &source);
    let scan = decode(&dir.review("cargo-metadata", &[]), "cargo-metadata");
    assert_eq!(scan, json!({"inspected":0,"unknown":0,"observations":[]}));
    source.push(b' ');
    dir.put(SOURCE, &source);
    rejected(&dir.review("cargo-metadata", &["--output", DEST]));
    assert!(!dir.0.join(DEST).exists());
}
