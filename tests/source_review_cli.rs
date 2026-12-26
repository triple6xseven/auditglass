//! Black-box regressions for offline multi-language source review.
//! All sources are inert, synthetic syntax fixtures. No build, import, query,
//! program, payload, network access, or application execution takes place.
use serde_json::{Value, json};
use std::{
    env, fs, io,
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
const SOURCE: &str = "проверка-PATH_CANARY.src";
const DEST: &str = "review.json";
const CANARIES: &[&str] = &[
    "PATH_CANARY",
    "QUERY_CANARY",
    "SECRET_CANARY",
    "IDENTIFIER_CANARY",
    "COMMENT_CANARY",
    "STRING_CANARY",
    "MALFORMED_CANARY",
];
const DYNAMIC: &str = "dynamic-sql-construction";
const LITERAL: &str = "literal-query";
const BINDING: &str = "literal-bound-parameters";
const UNKNOWN: &str = "unresolved-query";

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        loop {
            let path = env::temp_dir().join(format!(
                "auditglass-source-review-{}-{}",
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
    fn review(&self, language: &str, extra: &[&str]) -> Output {
        let mut args = vec!["source-review", "--language", language, "--source", SOURCE];
        args.extend_from_slice(extra);
        self.run(&args)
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
                "review output leaked raw source: {marker}"
            );
        }
    }
}
fn decode(output: &Output, language: &str) -> Value {
    assert_no_raw(output);
    assert!(
        output.status.success(),
        "{language}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.last(), Some(&b'\n'));
    let report: Value = serde_json::from_slice(&output.stdout).expect("valid review JSON");
    assert_eq!(report.as_object().unwrap().len(), 5);
    assert_eq!(report["schema"], 1);
    assert_eq!(report["language"], language);
    assert_eq!(report["parse_complete"], true);
    let rows = report["observations"].as_array().unwrap();
    assert_eq!(report["inspected_calls"], rows.len());
    for row in rows {
        assert_eq!(row.as_object().unwrap().len(), 5);
        assert!(row["line"].as_u64().unwrap() > 0);
        assert!(row["column"].as_u64().unwrap() > 0);
        assert!(!row["summary"].as_str().unwrap().is_empty());
        let kind = row["kind"].as_str().unwrap();
        assert!(matches!(kind, DYNAMIC | LITERAL | BINDING | UNKNOWN));
        assert_eq!(
            row["severity"],
            if kind == DYNAMIC { "medium" } else { "info" }
        );
        assert!(row.get("source").is_none());
    }
    report
}
fn rejected(output: &Output) {
    assert_no_raw(output);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        output.stdout.is_empty(),
        "partial syntax report escaped failure"
    );
    assert!(!output.stderr.is_empty());
}

/// Assert exact one-based line and UTF-8 byte column of method token, not
/// just aggregate counts. Fixtures keep one expected candidate per line.
fn assert_rows(report: &Value, source: &str, expected: &[(usize, &str, &str)]) {
    let rows = report["observations"].as_array().unwrap();
    assert_eq!(
        rows.len(),
        expected.len(),
        "unexpected candidate count: {report}"
    );
    let lines = source.lines().collect::<Vec<_>>();
    for (row, (line, method, kind)) in rows.iter().zip(expected) {
        let column = lines[*line - 1]
            .find(method)
            .expect("method token in fixture")
            + 1;
        assert_eq!(row["line"], *line, "review location: {row}");
        assert_eq!(row["column"], column, "review byte column: {row}");
        assert_eq!(
            row["kind"], *kind,
            "review expression classification: {row}"
        );
    }
}

fn review_fixture(language: &str, source: &str, expected: &[(usize, &str, &str)]) -> Value {
    let dir = Fixture::new();
    // Same syntax under Windows-style line endings and a single UTF-8 BOM.
    let crlf = source.replace('\n', "\r\n");
    let mut raw = vec![0xEF, 0xBB, 0xBF];
    raw.extend(crlf.as_bytes());
    dir.put(SOURCE, &raw);
    let first = dir.review(language, &[]);
    let second = dir.review(language, &[]);
    assert_eq!(first.stdout, second.stdout, "nondeterministic report");
    let report = decode(&first, language);
    assert_rows(&report, source, expected);
    assert_eq!(dir.read(SOURCE), raw);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    // Encoding presentation must not change observation positions/meaning.
    dir.put(SOURCE, source);
    assert_eq!(decode(&dir.review(language, &[]), language), report);
    report
}

const PYTHON: &str = concat!(
    "# COMMENT_CANARY cursor.execute('not a call')\n",
    "STRING_CANARY = \"cursor.execute('not a call')\"\n",
    "café = SECRET_CANARY; db.execute('QUERY_CANARY', (IDENTIFIER_CANARY,))\n",
    "db.executemany('QUERY_CANARY', SECRET_CANARY)\n",
    "db.execute('QUERY_CANARY' + IDENTIFIER_CANARY)\n",
    "db.execute(f'QUERY_CANARY {IDENTIFIER_CANARY}')\n",
    "db.execute('QUERY_' 'CANARY')\n",
    "db.execute(IDENTIFIER_CANARY)\n",
    "execute('QUERY_CANARY')\n",
);

#[test]
fn python_preserves_existing_candidate_contract_and_legacy_sql_review_output() {
    let report = review_fixture(
        "python",
        PYTHON,
        &[
            (3, "execute", BINDING),
            (4, "executemany", BINDING),
            (5, "execute", DYNAMIC),
            (6, "execute", DYNAMIC),
            (7, "execute", LITERAL),
            (8, "execute", UNKNOWN),
        ],
    );
    let dir = Fixture::new();
    dir.put(SOURCE, PYTHON);
    let legacy = dir.run(&["sql-review", "--source", SOURCE]);
    assert_no_raw(&legacy);
    assert!(legacy.status.success());
    let mut new = report;
    new.as_object_mut().unwrap().remove("language");
    assert_eq!(
        serde_json::from_slice::<Value>(&legacy.stdout).unwrap(),
        new
    );
}

const JAVA: &str = concat!(
    "class Example {\n",
    "  void review() {\n",
    "    // COMMENT_CANARY db.executeQuery(\"not a call\");\n",
    "    String text = \"STRING_CANARY db.execute(ignored)\";\n",
    "    String café = \"SECRET_CANARY\"; db.executeQuery(\"QUERY_CANARY\");\n",
    "    db.executeUpdate(\"QUERY_CANARY\" + IDENTIFIER_CANARY);\n",
    "    cx.prepareStatement(\"QUERY_CANARY\", 1);\n",
    "    ps.executeQuery();\n",
    "    db.execute(\"QUERY_\" + \"CANARY\");\n",
    "    db.execute(IDENTIFIER_CANARY);\n",
    "    db.execute(String.format(\"QUERY_CANARY %s\", IDENTIFIER_CANARY));\n",
    "    execute(\"QUERY_CANARY\");\n",
    "  }\n",
    "}\n",
);
#[test]
fn java_distinguishes_literal_overload_arguments_from_dynamic_or_unresolved_calls() {
    review_fixture(
        "java",
        JAVA,
        &[
            (5, "executeQuery", LITERAL),
            (6, "executeUpdate", DYNAMIC),
            (7, "prepareStatement", LITERAL),
            (8, "executeQuery", UNKNOWN),
            (9, "execute", LITERAL),
            (10, "execute", UNKNOWN),
            (11, "execute", DYNAMIC),
        ],
    );
}

#[test]
fn java_local_origin_evidence_survives_cli_without_disclosing_source() {
    let source = concat!(
        "class Example {\n",
        "  void review() {\n",
        "    String IDENTIFIER_CANARY = \"QUERY_CANARY\";\n",
        "    db.executeQuery(IDENTIFIER_CANARY);\n",
        "    String other = \"QUERY_CANARY\" + SECRET_CANARY;\n",
        "    db.executeQuery(other);\n",
        "    String mutable = \"QUERY_CANARY\"; mutable = SECRET_CANARY;\n",
        "    db.executeQuery(mutable);\n",
        "  }\n",
        "}\n",
    );
    let report = review_fixture(
        "java",
        source,
        &[
            (4, "executeQuery", LITERAL),
            (6, "executeQuery", UNKNOWN),
            (8, "executeQuery", UNKNOWN),
        ],
    );
    let rows = report["observations"].as_array().unwrap();
    assert!(
        rows[0]["summary"]
            .as_str()
            .unwrap()
            .contains("literal expression")
    );
    assert!(
        rows[1]["summary"]
            .as_str()
            .unwrap()
            .contains("possible string assembly")
    );
    assert!(
        !rows[2]["summary"]
            .as_str()
            .unwrap()
            .contains("immediately preceding")
    );
}

const JAVASCRIPT: &str = concat!(
    "// COMMENT_CANARY db.query('not a call');\n",
    "const note = \"STRING_CANARY db.execute('not a call')\";\n",
    "const café = SECRET_CANARY; db.query('QUERY_CANARY', [IDENTIFIER_CANARY]);\n",
    "db.execute('QUERY_CANARY');\n",
    "db.query(`QUERY_CANARY ${IDENTIFIER_CANARY}`);\n",
    "db.query('QUERY_CANARY' + IDENTIFIER_CANARY);\n",
    "db.query('QUERY_' + 'CANARY');\n",
    "db.query(IDENTIFIER_CANARY);\n",
    "db.query`QUERY_CANARY`;\n",
    "query('QUERY_CANARY');\n",
    "document.querySelector('QUERY_CANARY');\n",
    "String.raw`QUERY_CANARY ${IDENTIFIER_CANARY}`;\n",
);
#[test]
fn javascript_classifies_local_assembly_without_treating_comments_strings_or_tags_as_sql() {
    review_fixture(
        "javascript",
        JAVASCRIPT,
        &[
            (3, "query", BINDING),
            (4, "execute", LITERAL),
            (5, "query", DYNAMIC),
            (6, "query", DYNAMIC),
            (7, "query", LITERAL),
            (8, "query", UNKNOWN),
            (9, "query", UNKNOWN),
        ],
    );
}

const TYPESCRIPT: &str = concat!(
    "// COMMENT_CANARY db.query<string>('not a call');\n",
    "interface Row { label: string; }\n",
    "const café: string = SECRET_CANARY; db.query<Row>('QUERY_CANARY', [IDENTIFIER_CANARY]);\n",
    "db.execute(('QUERY_CANARY' as string));\n",
    "db.query<Row>(`QUERY_CANARY ${IDENTIFIER_CANARY}`);\n",
    "db.query<Row>('QUERY_CANARY' + IDENTIFIER_CANARY);\n",
    "db.execute(IDENTIFIER_CANARY as string);\n",
    "const note: string = \"STRING_CANARY db.query('not a call')\";\n",
);
#[test]
fn typescript_recognizes_generics_and_type_wrappers_without_evaluating_types() {
    review_fixture(
        "typescript",
        TYPESCRIPT,
        &[
            (3, "query", BINDING),
            (4, "execute", LITERAL),
            (5, "query", DYNAMIC),
            (6, "query", DYNAMIC),
            (7, "execute", UNKNOWN),
        ],
    );
}

const TSX: &str = concat!(
    "interface Props { label: string; }\n",
    "function View(props: Props) {\n",
    "  // COMMENT_CANARY db.execute('not a call');\n",
    "  const café = props.label; db.query('QUERY_CANARY', [IDENTIFIER_CANARY]);\n",
    "  return <section>\n",
    "    <p>STRING_CANARY db.query(not_a_call)</p>\n",
    "    <p>{db.execute('QUERY_CANARY')}</p>\n",
    "    <p>{db.query(`QUERY_CANARY ${IDENTIFIER_CANARY}`)}</p>\n",
    "    <p>{db.query(IDENTIFIER_CANARY)}</p>\n",
    "    <p>{db.query('QUERY_CANARY' + IDENTIFIER_CANARY)}</p>\n",
    "  </section>;\n",
    "}\n",
);
#[test]
fn tsx_inspects_calls_inside_expression_braces_but_not_inert_jsx_text() {
    review_fixture(
        "tsx",
        TSX,
        &[
            (4, "query", BINDING),
            (7, "execute", LITERAL),
            (8, "query", DYNAMIC),
            (9, "query", UNKNOWN),
            (10, "query", DYNAMIC),
        ],
    );
    // This is a genuine JSX tree, not TypeScript-only source that happens to
    // parse in both grammars. Explicitly selecting TS must not silently review it.
    let dir = Fixture::new();
    dir.put(SOURCE, TSX);
    rejected(&dir.review("typescript", &[]));
}

const PHP: &str = concat!(
    "<?php\n",
    "// COMMENT_CANARY $db->query('not a call');\n",
    "$note = \"STRING_CANARY plain source text\";\n",
    "$café = $SECRET_CANARY; $db->query('QUERY_CANARY');\n",
    "$db->prepare('QUERY_CANARY', $IDENTIFIER_CANARY);\n",
    "$db->query('QUERY_CANARY' . $IDENTIFIER_CANARY);\n",
    "$db->query(\"QUERY_CANARY $IDENTIFIER_CANARY\");\n",
    "$db->query('QUERY_' . 'CANARY');\n",
    "$db?->query($IDENTIFIER_CANARY);\n",
    "mysqli_query($connection, 'QUERY_CANARY');\n",
    "\\mysqli_prepare($connection, 'QUERY_CANARY' . $IDENTIFIER_CANARY);\n",
    "pg_query('QUERY_CANARY');\n",
    "pg_query($connection, $IDENTIFIER_CANARY);\n",
    "exec('QUERY_CANARY');\n",
    "?>\n",
    "<p>STRING_CANARY db.query(not_a_call)</p>\n",
);
#[test]
fn php_distinguishes_method_and_known_function_query_arguments_without_execution_claim() {
    review_fixture(
        "php",
        PHP,
        &[
            (4, "query", LITERAL),
            (5, "prepare", LITERAL),
            (6, "query", DYNAMIC),
            (7, "query", DYNAMIC),
            (8, "query", LITERAL),
            (9, "query", UNKNOWN),
            (10, "mysqli_query", LITERAL),
            (11, "mysqli_prepare", DYNAMIC),
            (12, "pg_query", LITERAL),
            (13, "pg_query", UNKNOWN),
        ],
    );
    let dir = Fixture::new();
    dir.put(SOURCE, "<p>STRING_CANARY no PHP opening tag</p>");
    rejected(&dir.review("php", &[]));
}

#[test]
fn syntax_errors_in_every_grammar_reject_the_whole_partial_review() {
    let dir = Fixture::new();
    for (language, source) in [
        (
            "python",
            "db.execute('QUERY_CANARY')\ndef MALFORMED_CANARY(\n",
        ),
        (
            "javascript",
            "db.query('QUERY_CANARY');\nfunction MALFORMED_CANARY(\n",
        ),
        (
            "typescript",
            "db.query<string>('QUERY_CANARY');\ninterface MALFORMED_CANARY {\n",
        ),
        (
            "tsx",
            "db.query('QUERY_CANARY');\nconst MALFORMED_CANARY = <div>\n",
        ),
        (
            "java",
            "class Example { void review() { db.executeQuery(\"QUERY_CANARY\");\nMALFORMED_CANARY(\n",
        ),
        (
            "php",
            "<?php $db->query('QUERY_CANARY');\nfunction MALFORMED_CANARY(\n",
        ),
    ] {
        dir.put(SOURCE, source);
        rejected(&dir.review(language, &["--output", DEST]));
        assert!(!dir.0.join(DEST).exists());
    }
    dir.put(SOURCE, PYTHON);
    rejected(&dir.review("MALFORMED_CANARY", &["--output", DEST]));
    rejected(&dir.review("python", &["--language", "java"]));
    rejected(&dir.run(&[
        "source-review",
        "--language",
        "python",
        "--source",
        "MALFORMED_CANARY.py",
    ]));
    rejected(&dir.run(&["source-review", "--language", "python"]));
    dir.put(SOURCE, [0xff]);
    rejected(&dir.review("python", &["--output", DEST]));
    dir.put(SOURCE, format!("\u{feff}\u{feff}{PYTHON}"));
    rejected(&dir.review("python", &["--output", DEST]));
    assert!(!dir.0.join(DEST).exists());
}

#[test]
fn input_byte_and_observation_limits_are_fail_closed() {
    let dir = Fixture::new();
    // Valid, simple source at the byte boundary, not a malformed giant token.
    let mut raw = vec![b'#'];
    raw.resize(2 * 1024 * 1024, b'x');
    dir.put(SOURCE, &raw);
    let report = decode(&dir.review("python", &[]), "python");
    assert_eq!(report["observations"], json!([]));
    assert_eq!(report["inspected_calls"], 0);
    raw.push(b'x');
    dir.put(SOURCE, &raw);
    for language in ["python", "javascript", "typescript", "tsx", "java", "php"] {
        rejected(&dir.review(language, &["--output", DEST]));
        assert!(!dir.0.join(DEST).exists());
    }
    // A small but excessive number of syntax observations may not be returned
    // as a truncated, apparently completed source review.
    dir.put(SOURCE, "db.query('QUERY_CANARY');\n".repeat(4097));
    rejected(&dir.review("javascript", &["--output", DEST]));
    assert!(!dir.0.join(DEST).exists());
}

#[test]
fn explicit_output_creates_a_new_file_without_overwrite_or_input_alias() {
    let dir = Fixture::new();
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend(JAVASCRIPT.as_bytes());
    dir.put(SOURCE, &bytes);
    let expected = dir.review("javascript", &[]);
    let _ = decode(&expected, "javascript");
    let created = dir.review("javascript", &["--output", DEST]);
    assert_no_raw(&created);
    assert!(created.status.success());
    assert!(created.stdout.is_empty());
    assert_eq!(dir.read(DEST), expected.stdout);
    for name in [SOURCE, DEST] {
        let output = dir.review("javascript", &["--output", name]);
        assert_no_raw(&output);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    }
    assert_eq!(dir.read(SOURCE), bytes);
    assert_eq!(dir.read(DEST), expected.stdout);
}
