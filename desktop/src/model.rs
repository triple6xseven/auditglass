//! One-shot local jobs used by the desktop worker. No browser, network,
//! external process, background scheduling, or persistent application state.

use auditglass::{
    Inputs, Report, analyze_with_advisories, artifact, compare, receipt, report, scope, snapshot,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug)]
pub enum Job {
    Demo,
    Audit {
        case_id: String,
        headers: Option<PathBuf>,
        browser: Option<PathBuf>,
        indicators: Option<PathBuf>,
        advisories: Option<PathBuf>,
    },
    Compare {
        before: PathBuf,
        after: PathBuf,
    },
    Receipt {
        report: PathBuf,
    },
    Verify {
        report: PathBuf,
        expected: String,
    },
    Export {
        result: Arc<ResultData>,
        path: PathBuf,
        format: OutputFormat,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum ResultData {
    Audit(Report),
    Comparison(compare::Comparison),
    Receipt(receipt::Receipt),
    Verified(bool),
    Exported,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum OutputFormat {
    #[default]
    Json,
    Markdown,
    Html,
    Csv,
}

fn read_optional(path: Option<&Path>) -> Result<Option<String>, &'static str> {
    path.map(|path| artifact::read_text(path, scope::MAX_ARTIFACT_BYTES))
        .transpose()
}

fn read_report(path: &Path) -> Result<String, &'static str> {
    artifact::read_exact(path, snapshot::MAX_REPORT_BYTES)
}

fn read_snapshot(path: &Path) -> Result<snapshot::Snapshot, &'static str> {
    // Drop the input text before reading another report. Comparisons retain
    // only the two sanitized snapshots, not their original JSON.
    let text = artifact::read_text(path, snapshot::MAX_REPORT_BYTES)?;
    snapshot::parse(&text)
}

fn json(encoded: serde_json::Result<String>) -> Result<String, &'static str> {
    encoded.map_err(|_| "cannot serialize report")
}

fn export_text(result: &ResultData, format: OutputFormat) -> Result<String, &'static str> {
    let mut data = match (result, format) {
        (ResultData::Audit(report), OutputFormat::Json) => {
            json(serde_json::to_string_pretty(report))?
        }
        (ResultData::Audit(report), OutputFormat::Markdown) => report::markdown(report),
        (ResultData::Audit(report), OutputFormat::Html) => report::html(report),
        (ResultData::Audit(report), OutputFormat::Csv) => report::csv(report),
        (ResultData::Comparison(comparison), OutputFormat::Json) => {
            json(serde_json::to_string_pretty(comparison))?
        }
        (ResultData::Receipt(receipt), OutputFormat::Json) => {
            json(serde_json::to_string_pretty(receipt))?
        }
        (ResultData::Verified(verified), OutputFormat::Json) => json(
            serde_json::to_string_pretty(&serde_json::json!({"schema": 1, "verified": verified})),
        )?,
        (ResultData::Exported, _) => return Err("no result available for export"),
        _ => return Err("only audit results support non-JSON export formats"),
    };
    // Keep file bytes identical to the CLI, including its terminating newline.
    if !data.ends_with('\n') {
        data.push('\n');
    }
    Ok(data)
}

/// Run one explicit operation on local files. The caller runs this off the UI
/// thread. Failures contain only static diagnostics; raw inputs are never part
/// of the returned job data. The caller controls the lifetime of result data.
pub fn run(job: Job) -> Result<ResultData, &'static str> {
    match job {
        Job::Demo => Ok(ResultData::Audit(analyze_with_advisories(
            Inputs {
                case_id: "DEMO-LOCAL",
                headers: Some(
                    "HTTP/1.1 200 OK\nContent-Type: text/html\nSet-Cookie: synthetic=not-a-real-secret\n\n",
                ),
                browser: Some(include_str!("../../examples/browser.json")),
                indicators: Some(include_str!("../../examples/indicators.txt")),
            },
            Some(include_str!("../../examples/advisories.json")),
        )?)),
        Job::Audit {
            case_id,
            headers,
            browser,
            indicators,
            advisories,
        } => {
            scope::validate_case_id(&case_id)?;
            let h = read_optional(headers.as_deref())?;
            let b = read_optional(browser.as_deref())?;
            let i = read_optional(indicators.as_deref())?;
            let a = read_optional(advisories.as_deref())?;
            let result = analyze_with_advisories(
                Inputs {
                    case_id: &case_id,
                    headers: h.as_deref(),
                    browser: b.as_deref(),
                    indicators: i.as_deref(),
                },
                a.as_deref(),
            )?;
            Ok(ResultData::Audit(result))
        }
        Job::Compare { before, after } => {
            let before = read_snapshot(&before)?;
            let after = read_snapshot(&after)?;
            Ok(ResultData::Comparison(compare::compare(&before, &after)?))
        }
        Job::Receipt { report } => {
            let text = read_report(&report)?;
            Ok(ResultData::Receipt(receipt::create(&text)?))
        }
        Job::Verify { report, expected } => {
            let text = read_report(&report)?;
            Ok(ResultData::Verified(receipt::verify(&text, &expected)?))
        }
        Job::Export {
            result,
            path,
            format,
        } => {
            let text = export_text(&result, format)?;
            artifact::write_new(&path, text.as_bytes())?;
            Ok(ResultData::Exported)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir();
            loop {
                let path = root.join(format!(
                    "auditglass-model-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                    Err(error) => panic!("test directory: {error}"),
                }
            }
        }

        fn file(&self, name: &str, data: impl AsRef<[u8]>) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, data).unwrap();
            path
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const CLEAN_BROWSER: &str = r#"{"secure_context":true,"mixed_content_count":0,"third_party_script_count":0,"insecure_form_count":0,"password_form_count":0,"uses_third_party_cookies":false}"#;
    const REPORT: &str = r#"{"schema":1,"case_id":"demo-1","findings":[],"indicators":[]}"#;

    #[test]
    fn audit_uses_same_engine_and_exports_identical_text() {
        let scratch = Scratch::new();
        let browser = scratch.file("browser.json", format!("\u{feff}{CLEAN_BROWSER}"));
        let indicators = scratch.file("indicators.txt", "example.test\n2001:db8::1");
        let expected = analyze_with_advisories(
            Inputs {
                case_id: "demo-1",
                headers: None,
                browser: Some(CLEAN_BROWSER),
                indicators: Some("example.test\n2001:db8::1"),
            },
            None,
        )
        .unwrap();
        let result = Arc::new(
            run(Job::Audit {
                case_id: "demo-1".into(),
                headers: None,
                browser: Some(browser),
                indicators: Some(indicators),
                advisories: None,
            })
            .unwrap(),
        );
        assert_eq!(*result, ResultData::Audit(expected.clone()));
        for (format, mut want) in [
            (
                OutputFormat::Json,
                serde_json::to_string_pretty(&expected).unwrap(),
            ),
            (OutputFormat::Markdown, report::markdown(&expected)),
            (OutputFormat::Html, report::html(&expected)),
            (OutputFormat::Csv, report::csv(&expected)),
        ] {
            if !want.ends_with('\n') {
                want.push('\n');
            }
            let path = scratch.0.join(format!("report-{format:?}"));
            assert_eq!(
                run(Job::Export {
                    result: Arc::clone(&result),
                    path: path.clone(),
                    format
                }),
                Ok(ResultData::Exported)
            );
            assert_eq!(fs::read(path).unwrap(), want.as_bytes());
        }
    }

    #[test]
    fn receipt_verify_and_compare_follow_cli_byte_semantics() {
        let scratch = Scratch::new();
        let plain = scratch.file("plain.json", REPORT);
        let bom_text = format!("\u{feff}{REPORT}\n");
        let bom = scratch.file("bom.json", &bom_text);
        let expected = receipt::create(&bom_text).unwrap();
        assert_eq!(
            run(Job::Receipt {
                report: bom.clone()
            }),
            Ok(ResultData::Receipt(expected.clone()))
        );
        assert_eq!(
            run(Job::Verify {
                report: bom.clone(),
                expected: expected.sha256.clone()
            }),
            Ok(ResultData::Verified(true))
        );
        assert_eq!(
            run(Job::Verify {
                report: plain.clone(),
                expected: expected.sha256
            }),
            Ok(ResultData::Verified(false))
        );
        let reference = snapshot::parse(REPORT).unwrap();
        assert_eq!(
            run(Job::Compare {
                before: plain,
                after: bom
            }),
            Ok(ResultData::Comparison(
                compare::compare(&reference, &reference).unwrap()
            ))
        );
    }

    #[test]
    fn export_refuses_overwrite_unsupported_and_placeholder_without_creating_file() {
        let scratch = Scratch::new();
        let existing = scratch.file("existing.json", "do not replace");
        let result = Arc::new(ResultData::Verified(false));
        assert!(
            run(Job::Export {
                result: Arc::clone(&result),
                path: existing.clone(),
                format: OutputFormat::Json
            })
            .is_err()
        );
        assert_eq!(fs::read(existing).unwrap(), b"do not replace");
        let blocked = scratch.0.join("not-created.html");
        assert!(
            run(Job::Export {
                result,
                path: blocked.clone(),
                format: OutputFormat::Html
            })
            .is_err()
        );
        assert!(
            run(Job::Export {
                result: Arc::new(ResultData::Exported),
                path: blocked.clone(),
                format: OutputFormat::Json
            })
            .is_err()
        );
        assert!(!blocked.exists());
        let valid = scratch.0.join("verified-false.json");
        assert_eq!(
            run(Job::Export {
                result: Arc::new(ResultData::Verified(false)),
                path: valid.clone(),
                format: OutputFormat::Json
            }),
            Ok(ResultData::Exported)
        );
        assert_eq!(
            fs::read_to_string(valid).unwrap(),
            "{\n  \"schema\": 1,\n  \"verified\": false\n}\n"
        );
    }

    #[test]
    fn invalid_case_admission_precedes_file_opening() {
        let result = run(Job::Audit {
            case_id: "../bad".into(),
            headers: Some(PathBuf::from("nonexistent")),
            browser: None,
            indicators: None,
            advisories: None,
        });
        assert_eq!(
            result,
            scope::validate_case_id("../bad").map(|_| ResultData::Exported)
        );
    }

    #[test]
    fn report_jobs_use_report_limit_not_artifact_limit() {
        let scratch = Scratch::new();
        let large = format!(
            "{REPORT}{}",
            " ".repeat(scope::MAX_ARTIFACT_BYTES + 1 - REPORT.len())
        );
        let path = scratch.file("large.json", &large);
        assert!(
            run(Job::Audit {
                case_id: "demo-1".into(),
                headers: None,
                browser: None,
                indicators: Some(path.clone()),
                advisories: None,
            })
            .is_err()
        );
        assert_eq!(
            run(Job::Receipt {
                report: path.clone()
            }),
            Ok(ResultData::Receipt(receipt::create(&large).unwrap()))
        );
        let small = scratch.file("small.json", REPORT);
        let reference = snapshot::parse(REPORT).unwrap();
        assert_eq!(
            run(Job::Compare {
                before: small,
                after: path
            }),
            Ok(ResultData::Comparison(
                compare::compare(&reference, &reference).unwrap()
            ))
        );
    }
}
