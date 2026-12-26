#![forbid(unsafe_code)]

use auditglass::{artifact, verification};
use auditglass_desktop::verification_runner;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

const HELP: &str = "auditglass-labcheck --i-own-target --manifest FILE [--output FILE]\nOne to four explicit defensive HEAD checks on a numeric loopback lab. Use only a lab you own. No arbitrary commands, redirects or response-body inspection. Reports contain observed results, not a penetration-test verdict.";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Check {
        manifest: PathBuf,
        output: Option<PathBuf>,
    },
}

fn path_argument(value: Option<OsString>) -> Result<PathBuf, &'static str> {
    let value = value.ok_or("missing file argument")?;
    if value.is_empty() || value.to_string_lossy().starts_with('-') {
        return Err("invalid file argument");
    }
    Ok(PathBuf::from(value))
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, &'static str> {
    let mut args = args.into_iter().peekable();
    if args.peek().is_some_and(|arg| arg == "--help") {
        args.next();
        return if args.next().is_none() {
            Ok(Command::Help)
        } else {
            Err("invalid or duplicate option; see --help")
        };
    }
    let mut authorized = false;
    let mut manifest = None;
    let mut output = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--i-own-target") if !authorized => authorized = true,
            Some("--manifest") if manifest.is_none() => {
                manifest = Some(path_argument(args.next())?);
            }
            Some("--output") if output.is_none() => {
                output = Some(path_argument(args.next())?);
            }
            _ => return Err("invalid or duplicate option; see --help"),
        }
    }
    if !authorized {
        return Err("explicit ownership confirmation required");
    }
    Ok(Command::Check {
        manifest: manifest.ok_or("explicit manifest required")?,
        output,
    })
}

/// Refuse existing outputs and clearly invalid output directories before
/// any HEAD checks. Exclusive creation at write time is still mandatory;
/// this preflight neither reserves the path nor eliminates filesystem races.
fn preflight_output(path: &Path) -> Result<(), &'static str> {
    artifact::validate_path(path)?;
    if path.file_name().is_none() {
        return Err("invalid output file path");
    }
    match std::fs::symlink_metadata(path) {
        Ok(_) => return Err("output file already exists"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err("cannot inspect output path"),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !std::fs::metadata(parent).is_ok_and(|meta| meta.is_dir()) {
        return Err("output directory is unavailable");
    }
    Ok(())
}

fn fail(message: &'static str, status: u8) -> ExitCode {
    // Never echo arguments, filesystem paths, URLs or dynamic parse errors.
    let _ = writeln!(io::stderr().lock(), "auditglass-labcheck: {message}");
    ExitCode::from(status)
}

fn write_stdout(data: &[u8]) -> Result<(), &'static str> {
    let mut out = io::stdout().lock();
    out.write_all(data)
        .and_then(|_| out.flush())
        .map_err(|_| "cannot write standard output")
}

fn main() -> ExitCode {
    let (manifest, output) = match parse_args(std::env::args_os().skip(1)) {
        Ok(Command::Help) => {
            return match write_stdout(format!("{HELP}\n").as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => fail(error, 1),
            };
        }
        Ok(Command::Check { manifest, output }) => (manifest, output),
        Err(error) => return fail(error, 2),
    };
    let input = match artifact::read_exact(&manifest, verification::MAX_MANIFEST_BYTES) {
        Ok(input) => input,
        Err(error) => return fail(error, 2),
    };
    let manifest = match verification::parse_manifest(&input) {
        Ok(manifest) => manifest,
        Err(error) => return fail(error, 2),
    };
    if let Some(path) = output.as_deref()
        && let Err(error) = preflight_output(path)
    {
        return fail(error, 1);
    }
    let report =
        match verification_runner::run(&manifest, true, &AtomicBool::new(false), &mut |_| {}) {
            Ok(report) => report,
            Err(error) => return fail(error, 1),
        };
    let expected_count = manifest.probes().len();
    let all_matched = expected_count > 0
        && report.probes.len() == expected_count
        && report.matched == expected_count
        && report
            .probes
            .iter()
            .all(|probe| probe.state == verification::ProbeState::Matched);
    let mut json = match serde_json::to_string_pretty(&report) {
        Ok(json) => json,
        Err(_) => return fail("cannot serialize lab report", 1),
    };
    json.push('\n');
    let result = match output.as_deref() {
        Some(path) => artifact::write_new(path, json.as_bytes()),
        None => write_stdout(json.as_bytes()),
    };
    if let Err(error) = result {
        return fail(error, 1);
    }
    if all_matched {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, &'static str> {
        parse_args(args.iter().map(OsString::from))
    }

    #[test]
    fn help_and_valid_arguments_have_explicit_contract() {
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
        assert_eq!(
            parse(&[
                "--output",
                "report.json",
                "--manifest",
                "local manifest.json",
                "--i-own-target"
            ]),
            Ok(Command::Check {
                manifest: "local manifest.json".into(),
                output: Some("report.json".into()),
            })
        );
    }

    #[test]
    fn invalid_options_and_missing_confirmation_fail_without_echoing_arguments() {
        for args in [
            vec![],
            vec!["--manifest", "synthetic-private-path"],
            vec!["--i-own-target"],
            vec!["--i-own-target", "--manifest"],
            vec!["--i-own-target", "--manifest", ""],
            vec!["--i-own-target", "--manifest", "--output"],
            vec!["--i-own-target", "--manifest", "x", "--i-own-target"],
            vec!["--i-own-target", "--manifest", "x", "--manifest", "y"],
            vec!["--i-own-target", "--manifest", "x", "--output"],
            vec!["--i-own-target", "--manifest", "x", "--output", ""],
            vec![
                "--i-own-target",
                "--manifest",
                "x",
                "--output",
                "y",
                "--output",
                "z",
            ],
            vec!["--i-own-target", "--manifest", "x", "synthetic-private-url"],
            vec!["--help", "--i-own-target"],
        ] {
            let error = parse(&args).unwrap_err();
            assert!(!error.contains("synthetic-private"));
        }
    }

    #[test]
    fn existing_output_paths_fail_before_any_checks() {
        assert!(preflight_output(Path::new(".")).is_err());
        let executable = std::env::current_exe().unwrap();
        assert!(preflight_output(&executable).is_err());
        // A regular file cannot also be the parent directory for a new file.
        assert!(preflight_output(&executable.join("not-a-directory")).is_err());
    }
}
