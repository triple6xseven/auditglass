//! Black-box tests of the shipped aggregate-only document importer.
//! Every report is synthetic. No scanner, command or network is invoked.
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
                "auditglass-import-{}-{}",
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

    fn put_json(&self, name: &str, data: &Value, bom: bool) -> Vec<u8> {
        let mut bytes = if bom {
            vec![0xEF, 0xBB, 0xBF]
        } else {
            Vec::new()
        };
        bytes.extend(serde_json::to_vec(data).unwrap());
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

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const SOURCE: &str = "отчёт-PATH_CANARY.json";
const CANARIES: &[&str] = &[
    "PATH_CANARY",
    "COMPONENT_CANARY",
    "PACKAGE_CANARY",
    "ASSET_CANARY",
    "SECRET_CANARY",
    "MESSAGE_CANARY",
    "TITLE_CANARY",
    "PAYLOAD_CANARY",
    "URL_CANARY",
    "ALERT_CANARY",
    "MALFORMED_CANARY",
    "RULE_CANARY",
    "PRIVATE_IDENTIFIER_CANARY",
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

fn summary(
    result_sections: usize,
    severity_counts: [usize; 6], // info, low, medium, high, critical, unknown
    components: usize,
    cves: &[&str],
) -> Value {
    let [info, low, medium, high, critical, unknown] = severity_counts;
    json!({
        "records":severity_counts.iter().sum::<usize>(),
        "result_sections":result_sections,
        "info":info,"low":low,"medium":medium,"high":high,
        "critical":critical,"unknown":unknown,
        "components":components,"cves":cves
    })
}

fn decode(output: &Output, format: &str, wanted: &Value) -> Value {
    no_raw(output);
    assert!(
        output.status.success(),
        "{format}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.last(), Some(&b'\n'));
    let result: Value = serde_json::from_slice(&output.stdout).expect("valid aggregate JSON");
    assert_eq!(result, json!({"schema":1,"format":format,"summary":wanted}));
    result
}

fn fixture(format: &str, input: Value, wanted: Value) {
    let dir = Fixture::new();
    let raw = dir.put_json(SOURCE, &input, true);
    let args = ["import", "--format", format, "--report", SOURCE];
    let first = dir.run(&args);
    let second = dir.run(&args);
    assert_eq!(
        decode(&first, format, &wanted),
        decode(&second, format, &wanted)
    );
    assert_eq!(first.stdout, second.stdout, "nondeterministic import");
    assert_eq!(dir.read(SOURCE), raw);
    assert_eq!(
        fs::read_dir(&dir.0).unwrap().count(),
        1,
        "import wrote additional files"
    );
}

fn cyclone() -> Value {
    json!({
        "bomFormat":"CycloneDX","specVersion":"1.6","version":1,
        "metadata":{"component":{"type":"application","name":"COMPONENT_CANARY","version":"1.0"}},
        "components":[
            {"type":"library","name":"COMPONENT_CANARY-a","version":"1",
                "components":[{"type":"library","name":"COMPONENT_CANARY-child"}]},
            {"type":"framework","name":"COMPONENT_CANARY-b"}
        ],
        "vulnerabilities":[
            {"id":"CVE-2026-1234","ratings":[{"severity":"low"},{"severity":"high"}],"description":"MESSAGE_CANARY"},
            {"id":"CVE-2025-0001","ratings":[{"severity":"medium"},{"severity":"critical"}],"detail":"SECRET_CANARY"},
            {"id":"PRIVATE_IDENTIFIER_CANARY","ratings":[{"severity":"none"}],"recommendation":"PAYLOAD_CANARY"},
            {"id":"CVE-2026-1234","ratings":[{"severity":"info"}]},
            {"id":"CVE-2026-1234-suffix","ratings":[{"severity":"medium"}],"source":{"url":"https://URL_CANARY.example/"}},
            {"ratings":[{"severity":"low"}]},
            {"id":"CVE-2026-9999-suffix","ratings":[{"score":9.9}]}
        ]
    })
}

#[test]
fn cyclone_counts_explicit_components_and_each_vulnerability_using_maximum_reported_rating() {
    fixture(
        "cyclonedx",
        cyclone(),
        summary(
            1,
            [1, 1, 1, 1, 1, 2],
            4,
            &["CVE-2025-0001", "CVE-2026-1234"],
        ),
    );
}

fn trivy() -> Value {
    json!({
        "SchemaVersion":2,
        "ArtifactName":"/PATH_CANARY/root",
        "Results":[
            {
                "Target":"https://URL_CANARY.example/","Class":"os-pkgs","Type":"debian",
                "Packages":[{"Name":"PACKAGE_CANARY-a","Version":"1"},{"Name":"PACKAGE_CANARY-b","Version":"2"}],
                "Vulnerabilities":[
                    {"VulnerabilityID":"CVE-2026-1234","Severity":"HIGH","PkgName":"PACKAGE_CANARY","Title":"TITLE_CANARY"},
                    {"VulnerabilityID":"CVE-2025-0001","Severity":"CRITICAL","Description":"MESSAGE_CANARY"},
                    {"VulnerabilityID":"PRIVATE_IDENTIFIER_CANARY","Severity":"INFO"},
                    {"VulnerabilityID":"CVE-2026-9999-suffix","Severity":"UNRECOGNIZED"},
                    {"VulnerabilityID":"CVE-2026-1234","Severity":"LOW"}
                ],
                "Misconfigurations":[
                    {"ID":"CVE-2026-8888","Status":"FAIL","Severity":"MEDIUM","Message":"PAYLOAD_CANARY"},
                    {"ID":"RULE_CANARY-1","Status":"PASS","Severity":"CRITICAL"},
                    {"ID":"RULE_CANARY-2","Status":"EXCEPTION","Severity":"HIGH"},
                    {"ID":"RULE_CANARY-3","Status":"FAIL","Severity":"LOW"}
                ],
                "Secrets":[{"RuleID":"RULE_CANARY","Match":"SECRET_CANARY","Title":"TITLE_CANARY"}]
            },
            {"Target":"ASSET_CANARY","Vulnerabilities":[],"Secrets":{"not_a_result_array":"SECRET_CANARY"}},
            {"Target":"PATH_CANARY","Packages":[]}
        ]
    })
}

#[test]
fn trivy_counts_vulnerabilities_and_only_failed_misconfigurations_not_secrets_or_passes() {
    fixture(
        "trivy",
        trivy(),
        summary(
            3,
            [1, 2, 1, 1, 1, 1],
            2,
            &["CVE-2025-0001", "CVE-2026-1234"],
        ),
    );
}

fn sarif() -> Value {
    json!({
        "version":"2.1.0",
        "runs":[
            {
                "tool":{"driver":{"name":"RULE_CANARY"}},
                "results":[
                    {"level":"error","ruleId":"RULE_CANARY","message":{"text":"MESSAGE_CANARY CVE-2026-9999"},
                     "locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///PATH_CANARY"}}}],
                     "properties":{"cve":"CVE-2026-1234","cves":["CVE-2026-1234","CVE-2026-9999-suffix","prefix-CVE-2026-7777",42]}},
                    {"level":"warning","message":{"text":"SECRET_CANARY"},"properties":{"cves":["CVE-2025-0001","CVE-2026-1234"]}},
                    {"level":"note","message":{"text":"PAYLOAD_CANARY"}},
                    {"level":"none","message":{"text":"MESSAGE_CANARY"}},
                    {"message":{"text":"TITLE_CANARY"}},
                    {"level":"critical","message":{"text":"MESSAGE_CANARY"}},
                    {"level":"error","ruleId":"CVE-2026-8888","message":{"text":"TITLE_CANARY"}}
                ]
            },
            {"tool":{"driver":{"name":"RULE_CANARY"}},"results":[]},
            {"tool":{"driver":{"name":"RULE_CANARY"}},"results":null}
        ]
    })
}

#[test]
fn sarif_projects_explicit_levels_and_exact_cve_properties_not_free_text_or_rule_ids() {
    fixture(
        "sarif",
        sarif(),
        summary(
            2,
            [1, 1, 1, 2, 0, 2],
            0,
            &["CVE-2025-0001", "CVE-2026-1234"],
        ),
    );
}

fn zap() -> Value {
    json!({
        "@programName":"ZAP","@version":"2.15.0",
        "site":[
            {"@name":"https://URL_CANARY.example/", "alerts":[
                {"riskcode":"3","alert":"ALERT_CANARY","confidence":"1",
                 "reference":"https://URL_CANARY.example/CVE-2026-1234",
                 "instances":[{"uri":"https://URL_CANARY.example/","attack":"PAYLOAD_CANARY","evidence":"SECRET_CANARY"},
                              {"uri":"https://URL_CANARY.example/2"}]},
                {"riskcode":"2","riskdesc":"High (ignored)","desc":"MESSAGE_CANARY"},
                {"riskcode":1,"name":"TITLE_CANARY"},
                {"riskcode":0,"otherinfo":"PATH_CANARY"},
                {"confidence":"3","alert":"ALERT_CANARY"},
                {"riskcode":"critical","alert":"ALERT_CANARY"},
                {"riskcode":"4","alert":"ALERT_CANARY"}
            ]},
            {"@name":"ASSET_CANARY","alerts":[]}
        ]
    })
}

#[test]
fn zap_counts_alerts_not_instances_and_only_uses_explicit_risk_codes() {
    fixture("zap", zap(), summary(2, [1, 1, 1, 1, 0, 3], 0, &[]));
}

#[test]
fn absent_result_sections_are_distinct_from_explicit_empty_arrays() {
    for (format, absent, present) in [
        (
            "cyclonedx",
            json!({"bomFormat":"CycloneDX","specVersion":"1.5"}),
            json!({"bomFormat":"CycloneDX","specVersion":"1.5","vulnerabilities":[]}),
        ),
        (
            "trivy",
            json!({"SchemaVersion":2}),
            json!({"SchemaVersion":2,"Results":[{"Vulnerabilities":[]}]}),
        ),
        (
            "sarif",
            json!({"version":"2.1.0","runs":null}),
            json!({"version":"2.1.0","runs":[{"results":[]}]}),
        ),
        ("zap", json!({"site":[]}), json!({"site":[{"alerts":[]}]})),
    ] {
        fixture(format, absent, summary(0, [0; 6], 0, &[]));
        fixture(format, present, summary(1, [0; 6], 0, &[]));
    }
}

fn rejected(output: &Output) {
    no_raw(output);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty(), "partial report");
    assert!(!output.stderr.is_empty(), "failure lacks static diagnostic");
}

#[test]
fn malformed_and_unsupported_reports_fail_closed_without_creating_output() {
    let dir = Fixture::new();
    for (format, input) in [
        (
            "cyclonedx",
            json!({"bomFormat":"CycloneDX","specVersion":"9.9","vulnerabilities":[]}),
        ),
        (
            "cyclonedx",
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[{"ratings":[{"severity":"MALFORMED_CANARY"}]}]}),
        ),
        ("trivy", json!({"SchemaVersion":1,"Results":[]})),
        (
            "trivy",
            json!({"SchemaVersion":2,"Results":[{"Vulnerabilities":"MALFORMED_CANARY"}]}),
        ),
        ("sarif", json!({"version":"2.0.0","runs":[]})),
        (
            "sarif",
            json!({"version":"2.1.0","runs":[{"results":"MALFORMED_CANARY"}]}),
        ),
        ("zap", json!({"site":[{"alerts":"MALFORMED_CANARY"}]})),
        ("zap", json!({"site":[{"alerts":["MALFORMED_CANARY"]}]})),
    ] {
        dir.put_json("invalid.json", &input, false);
        rejected(&dir.run(&[
            "import",
            "--format",
            format,
            "--report",
            "invalid.json",
            "--output",
            "invalid-output.json",
        ]));
        assert!(!dir.0.join("invalid-output.json").exists());
    }
    for malformed in [
        r#"{"version":"2.1.0","version":"2.1.0","runs":[]}"#,
        r#"{"version":"2.1.0","runs":[]}{}"#,
    ] {
        dir.put("invalid.json", malformed);
        rejected(&dir.run(&["import", "--format", "sarif", "--report", "invalid.json"]));
    }
    dir.put("oversize.json", vec![b'X'; 16 * 1024 * 1024 + 1]);
    rejected(&dir.run(&[
        "import",
        "--format",
        "zap",
        "--report",
        "oversize.json",
        "--output",
        "invalid-output.json",
    ]));
    assert!(!dir.0.join("invalid-output.json").exists());

    dir.put("invalid.json", "{MALFORMED_CANARY");
    rejected(&dir.run(&["import", "--format", "zap", "--report", "invalid.json"]));
    dir.put_json("valid.json", &zap(), false);
    rejected(&dir.run(&[
        "import",
        "--format",
        "MALFORMED_CANARY",
        "--report",
        "valid.json",
    ]));
    rejected(&dir.run(&[
        "import",
        "--format",
        "zap",
        "--report",
        "MALFORMED_CANARY.json",
    ]));
    rejected(&dir.run(&[
        "import",
        "--format",
        "zap",
        "--report",
        "valid.json",
        "--format",
        "sarif",
    ]));
}

#[test]
fn import_output_preserves_existing_destination_and_input_alias() {
    let dir = Fixture::new();
    let raw = dir.put_json(SOURCE, &zap(), true);
    let args = ["import", "--format", "zap", "--report", SOURCE];
    let expected = dir.run(&args);
    decode(&expected, "zap", &summary(2, [1, 1, 1, 1, 0, 3], 0, &[]));

    let mut save = args.to_vec();
    save.extend(["--output", "aggregate.json"]);
    let created = dir.run(&save);
    no_raw(&created);
    assert!(created.status.success());
    assert!(created.stdout.is_empty());
    assert_eq!(dir.read("aggregate.json"), expected.stdout);

    let repeated = dir.run(&save);
    no_raw(&repeated);
    assert!(!repeated.status.success());
    assert!(repeated.stdout.is_empty());
    assert_eq!(dir.read("aggregate.json"), expected.stdout);

    let mut alias = args.to_vec();
    alias.extend(["--output", SOURCE]);
    let alias = dir.run(&alias);
    no_raw(&alias);
    assert!(!alias.status.success());
    assert!(alias.stdout.is_empty());
    assert_eq!(dir.read(SOURCE), raw);
}
