//! Explicit local-file adapter for the pure review plan.
//!
//! Only individually selected artifacts for included steps are read;
//! there is no directory traversal, target discovery, or network activity.
//! As with the shared artifact reader, paths must refer to trusted local
//! evidence, not an adversarial filesystem.

use crate::{
    artifact, exploit_refs,
    plan::{self, Evidence, EvidenceInput, PlanReport, Profile, StepReport},
    scope,
};
use std::path::{Path, PathBuf};

/// Each selected file is independent; leaving one absent does not supply
/// evidence by inference from another. CVEs are explicitly supplied labels.
#[derive(Default, Clone)]
pub struct PlanPaths {
    pub headers: Option<PathBuf>,
    pub browser: Option<PathBuf>,
    pub indicators: Option<PathBuf>,
    pub advisories: Option<PathBuf>,
    pub source: Option<PathBuf>,
    pub metadata: Option<PathBuf>,
    pub assets: Option<PathBuf>,
    pub cves: Vec<String>,
}

enum Loaded {
    Missing,
    Text(String),
    Invalid(&'static str),
}

impl Loaded {
    fn evidence(&self) -> EvidenceInput<'_> {
        match self {
            Self::Missing => EvidenceInput::Missing,
            Self::Text(text) => EvidenceInput::Text(text),
            Self::Invalid(error) => EvidenceInput::Invalid(error),
        }
    }
}

fn load_selected(
    included: bool,
    path: Option<&Path>,
    limit: usize,
    read: &mut impl FnMut(&Path, usize) -> Result<String, &'static str>,
) -> Loaded {
    // Exclusion is evaluated before even invoking the reader (including
    // its path validation and metadata preflight).
    if !included {
        return Loaded::Missing;
    }
    let Some(path) = path else {
        return Loaded::Missing;
    };
    match read(path, limit) {
        Ok(text) => Loaded::Text(text),
        Err(error) => Loaded::Invalid(error),
    }
}

/// Read selected local text artifacts and run the pure, deterministic plan.
/// A selected unreadable/invalid artifact becomes a failed evidence input;
/// an unselected file remains missing. Excluded files are not accessed.
///
/// The case label is checked before any file I/O. Six ordinary inputs are
/// bounded by the shared 2 MiB per-artifact ceiling and CVE metadata by
/// its own 16 MiB ceiling. This bounded loading phase happens before the
/// pure plan invokes `progress` after terminal steps; cancellation through
/// that callback applies to the remaining analysis steps, not to an
/// in-progress file read. No synthetic progress/results are emitted.
pub fn run_paths(
    case_id: &str,
    profile: Profile,
    paths: &PlanPaths,
    progress: &mut dyn FnMut(&StepReport) -> bool,
) -> Result<PlanReport, &'static str> {
    run_paths_with_reader(case_id, profile, paths, progress, &mut artifact::read_text)
}

fn run_paths_with_reader(
    case_id: &str,
    profile: Profile,
    paths: &PlanPaths,
    progress: &mut dyn FnMut(&StepReport) -> bool,
    read: &mut impl FnMut(&Path, usize) -> Result<String, &'static str>,
) -> Result<PlanReport, &'static str> {
    scope::validate_case_id(case_id)?;

    let limit = scope::MAX_ARTIFACT_BYTES;
    let headers = load_selected(
        profile.includes("headers"),
        paths.headers.as_deref(),
        limit,
        read,
    );
    let browser = load_selected(
        profile.includes("browser"),
        paths.browser.as_deref(),
        limit,
        read,
    );
    let indicators = load_selected(
        profile.includes("indicators"),
        paths.indicators.as_deref(),
        limit,
        read,
    );
    let advisories = load_selected(
        profile.includes("advisories"),
        paths.advisories.as_deref(),
        limit,
        read,
    );
    let source = load_selected(
        profile.includes("sql-source"),
        paths.source.as_deref(),
        limit,
        read,
    );
    let references = profile.includes("cve-references");
    let metadata = load_selected(
        references,
        paths.metadata.as_deref(),
        exploit_refs::MAX_METADATA_BYTES,
        read,
    );
    let assets = load_selected(
        profile.includes("assets"),
        paths.assets.as_deref(),
        limit,
        read,
    );

    plan::run_with_progress(
        case_id,
        profile,
        Evidence {
            headers: headers.evidence(),
            browser: browser.evidence(),
            indicators: indicators.evidence(),
            advisories: advisories.evidence(),
            source: source.evidence(),
            metadata: metadata.evidence(),
            assets: assets.evidence(),
            cves: if references { &paths.cves } else { &[] },
        },
        progress,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::StepStatus;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn step<'a>(report: &'a PlanReport, id: &str) -> &'a StepReport {
        report.steps.iter().find(|step| step.id == id).unwrap()
    }

    fn all_paths() -> PlanPaths {
        PlanPaths {
            headers: Some("selected-headers".into()),
            browser: Some("selected-browser".into()),
            indicators: Some("selected-indicators".into()),
            advisories: Some("selected-advisories".into()),
            source: Some("selected-source".into()),
            metadata: Some("selected-metadata".into()),
            assets: Some("selected-assets".into()),
            cves: vec!["CVE-2025-1234".into()],
        }
    }

    #[test]
    fn invalid_case_reaches_neither_file_reader_nor_progress_callback() {
        let paths = all_paths();
        let result = run_paths_with_reader(
            "bad/case",
            Profile::Full,
            &paths,
            &mut |_| panic!("invalid case reached plan progress"),
            &mut |_, _| panic!("invalid case reached the reader"),
        );
        assert!(result.is_err());
    }

    #[test]
    fn no_selected_paths_never_invokes_reader_or_infers_evidence() {
        let report = run_paths_with_reader(
            "CASE",
            Profile::Full,
            &PlanPaths::default(),
            &mut |_| true,
            &mut |_, _| panic!("unselected path reached the reader"),
        )
        .unwrap();
        assert_eq!(report.steps.len(), 7);
        assert!(
            report
                .steps
                .iter()
                .all(|step| step.status == StepStatus::Missing)
        );
    }

    #[test]
    fn profile_selection_gates_reader_calls_and_each_path_has_its_own_cap() {
        let paths = all_paths();
        let fields = [
            ("headers", "selected-headers", scope::MAX_ARTIFACT_BYTES),
            ("browser", "selected-browser", scope::MAX_ARTIFACT_BYTES),
            (
                "indicators",
                "selected-indicators",
                scope::MAX_ARTIFACT_BYTES,
            ),
            (
                "advisories",
                "selected-advisories",
                scope::MAX_ARTIFACT_BYTES,
            ),
            ("sql-source", "selected-source", scope::MAX_ARTIFACT_BYTES),
            (
                "cve-references",
                "selected-metadata",
                exploit_refs::MAX_METADATA_BYTES,
            ),
            ("assets", "selected-assets", scope::MAX_ARTIFACT_BYTES),
        ];
        for profile in Profile::ALL {
            let mut seen = Vec::new();
            let report = run_paths_with_reader(
                "CASE",
                profile,
                &paths,
                &mut |_| true,
                &mut |path, max_bytes| {
                    seen.push((path.to_owned(), max_bytes));
                    Err("fixture read error")
                },
            )
            .unwrap();
            let expected: Vec<_> = fields
                .iter()
                .filter(|(id, _, _)| profile.includes(id))
                .map(|(_, path, cap)| (PathBuf::from(path), *cap))
                .collect();
            assert_eq!(seen, expected);
            for (id, _, _) in fields {
                assert_eq!(
                    step(&report, id).status,
                    if profile.includes(id) {
                        StepStatus::Failed
                    } else {
                        StepStatus::Excluded
                    }
                );
            }
        }
    }

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            loop {
                let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir()
                    .join(format!("auditglass-plan-io-{}-{n}", std::process::id()));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("cannot create test directory: {}", e.kind()),
                }
            }
        }
        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn actual_bom_and_unicode_path_and_missing_vs_invalid_are_distinct() {
        let scratch = Scratch::new();
        let path = scratch.file("артефакт-é.txt");
        std::fs::write(
            &path,
            "\u{feff}HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
        )
        .unwrap();
        let paths = PlanPaths {
            headers: Some(path),
            browser: None,
            indicators: Some(scratch.file("PRIVATE-MISSING-NAME.txt")),
            source: Some(scratch.file("PRIVATE-EXCLUDED-NAME.py")),
            ..Default::default()
        };
        let report = run_paths("CASE", Profile::Web, &paths, &mut |_| true).unwrap();
        assert_eq!(step(&report, "headers").status, StepStatus::Completed);
        assert_eq!(step(&report, "browser").status, StepStatus::Missing);
        assert_eq!(step(&report, "indicators").status, StepStatus::Failed);
        assert_eq!(step(&report, "sql-source").status, StepStatus::Excluded);
        assert!(!serde_json::to_string(&report).unwrap().contains("PRIVATE"));
    }

    #[test]
    fn actual_file_boundaries_and_failure_do_not_echo_raw_text_or_path() {
        let scratch = Scratch::new();
        let invalid = scratch.file("PRIVATE-BINARY-NAME.txt");
        std::fs::write(&invalid, b"PRIVATE-BINARY\0").unwrap();
        let oversized = scratch.file("PRIVATE-OVERSIZED-NAME.txt");
        // A sparse file is enough to exercise metadata preflight without a
        // huge fixture or reading its contents.
        std::fs::File::create(&oversized)
            .unwrap()
            .set_len(scope::MAX_ARTIFACT_BYTES as u64 + 1)
            .unwrap();
        let metadata = scratch.file("PRIVATE-METADATA-NAME.csv");
        std::fs::File::create(&metadata)
            .unwrap()
            .set_len(exploit_refs::MAX_METADATA_BYTES as u64 + 1)
            .unwrap();
        let paths = PlanPaths {
            headers: Some(invalid),
            indicators: Some(oversized),
            metadata: Some(metadata),
            cves: vec!["CVE-2025-1234".into()],
            ..Default::default()
        };
        let result = run_paths("CASE", Profile::Full, &paths, &mut |_| true).unwrap();
        assert_eq!(step(&result, "headers").status, StepStatus::Failed);
        assert_eq!(step(&result, "indicators").status, StepStatus::Failed);
        assert_eq!(step(&result, "cve-references").status, StepStatus::Failed);
        assert!(!serde_json::to_string(&result).unwrap().contains("PRIVATE"));
    }

    #[test]
    fn analysis_progress_is_forwarded_and_cancellation_remains_a_plan_transition() {
        let paths = all_paths();
        let mut read_count = 0;
        let mut callbacks = 0;
        let report = run_paths_with_reader(
            "CASE",
            Profile::Full,
            &paths,
            &mut |_| {
                callbacks += 1;
                false
            },
            &mut |_, _| {
                read_count += 1;
                Err("fixture read error")
            },
        )
        .unwrap();
        // All selected artifacts load before the terminal-step progress
        // callback. The plan, not this adapter, determines cancellation.
        assert_eq!(read_count, 7);
        assert!(callbacks >= 1);
        assert!(report.cancelled > 0);
        assert_eq!(report.failed, 1);
    }
}
