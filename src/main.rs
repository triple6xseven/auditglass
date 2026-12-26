#![forbid(unsafe_code)]
use auditglass::{Inputs, analyze_with_advisories, compare, receipt, report, scope, snapshot};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const HELP: &str = concat!(
    "AuditGlass 0.2 — local defensive web evidence analysis\n",
    "  auditglass audit --case CASE [--headers FILE] [--browser FILE] [--indicators FILE] [--advisories FILE] [--format json|markdown|html|csv] [--output FILE]\n",
    "  auditglass compare --before FILE --after FILE [--output FILE]\n",
    "  auditglass receipt --report FILE [--output FILE]\n",
    "  auditglass verify --report FILE --sha256 HASH [--output FILE]\n",
    "All inputs are local UTF-8 files (BOM accepted); no network, credentials or command execution.\n",
);

type Opts = BTreeMap<String, OsString>;
fn options(
    mut args: impl Iterator<Item = OsString>,
    allowed: &[&str],
) -> Result<Opts, &'static str> {
    let mut output = BTreeMap::new();
    while let Some(flag) = args.next() {
        let name = flag.to_str().ok_or("invalid option")?;
        if !allowed.contains(&name) {
            return Err("unknown option; see --help");
        }
        let value = args.next().ok_or("missing option value")?;
        if output.insert(name.to_owned(), value).is_some() {
            return Err("duplicate option");
        }
    }
    Ok(output)
}
fn take_path(options: &mut Opts, key: &str) -> Option<PathBuf> {
    options.remove(key).map(PathBuf::from)
}
fn take_text(options: &mut Opts, key: &str) -> Result<Option<String>, &'static str> {
    options
        .remove(key)
        .map(|s| s.into_string().map_err(|_| "invalid textual option"))
        .transpose()
}
fn required_file(options: &mut Opts, key: &str) -> Result<PathBuf, &'static str> {
    take_path(options, key).ok_or("missing required file option")
}

fn validate_path(_path: &Path) -> Result<(), &'static str> {
    // Refuse non-local Windows path namespaces before any filesystem call.
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if let Some(Component::Prefix(prefix)) = _path.components().next() {
            if !matches!(prefix.kind(), Prefix::Disk(_)) {
                return Err("network and device path namespaces are not supported");
            }
        }
        // Alternate data streams and reserved DOS devices are not regular artifacts.
        for component in _path.components() {
            if let Component::Normal(name) = component {
                let name = name.to_string_lossy();
                let stem = name
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(' ')
                    .to_ascii_uppercase();
                if name.contains(':')
                    || matches!(
                        stem.as_str(),
                        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                    )
                    || (stem.starts_with("COM") || stem.starts_with("LPT"))
                        && stem.chars().count() == 4
                        && stem
                            .chars()
                            .last()
                            .is_some_and(|c| matches!(c, '1'..='9' | '¹' | '²' | '³'))
                {
                    return Err("device names and alternate streams are not supported");
                }
            }
        }
    }
    Ok(())
}
fn read_exact(path: &Path, max_bytes: usize) -> Result<String, &'static str> {
    validate_path(path)?;
    // Preflight rejects FIFOs and symlinks before opening; verify the opened handle too.
    // The operator must choose a trusted local directory, not an adversarial filesystem.
    let before = std::fs::symlink_metadata(path).map_err(|_| "cannot inspect artifact")?;
    if !before.is_file() || before.len() > max_bytes as u64 {
        return Err("artifact is not a bounded regular file");
    }
    let f = std::fs::File::open(path).map_err(|_| "cannot open local artifact")?;
    let meta = f.metadata().map_err(|_| "cannot inspect artifact")?;
    if !meta.is_file() || meta.len() > max_bytes as u64 {
        return Err("artifact is not a bounded regular file");
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    f.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read local artifact")?;
    scope::validate_artifact(&bytes, max_bytes)?;
    String::from_utf8(bytes).map_err(|_| "invalid UTF-8 artifact")
}
fn read_bounded(path: &Path) -> Result<String, &'static str> {
    let mut text = read_exact(path, scope::MAX_ARTIFACT_BYTES)?;
    if text.starts_with('\u{feff}') {
        text.drain(..3);
    }
    Ok(text)
}
struct Output {
    data: String,
    path: Option<PathBuf>,
    code: u8,
}
fn json(value: &impl serde::Serialize) -> Result<String, &'static str> {
    serde_json::to_string_pretty(value).map_err(|_| "cannot serialize report")
}
fn dispatch(mut args: impl Iterator<Item = OsString>) -> Result<Output, &'static str> {
    let command = args.next().ok_or("expected command; see --help")?;
    let (data, path, code) = match command.to_str() {
        Some("audit") => {
            let mut opts = options(
                args,
                &[
                    "--case",
                    "--headers",
                    "--browser",
                    "--indicators",
                    "--advisories",
                    "--format",
                    "--output",
                ],
            )?;
            let case = take_text(&mut opts, "--case")?.ok_or("missing case id")?;
            scope::validate_case_id(&case)?;
            let format = take_text(&mut opts, "--format")?.unwrap_or_else(|| "json".to_owned());
            if !matches!(format.as_str(), "json" | "markdown" | "html" | "csv") {
                return Err("unsupported format");
            }
            let h = take_path(&mut opts, "--headers")
                .as_deref()
                .map(read_bounded)
                .transpose()?;
            let b = take_path(&mut opts, "--browser")
                .as_deref()
                .map(read_bounded)
                .transpose()?;
            let i = take_path(&mut opts, "--indicators")
                .as_deref()
                .map(read_bounded)
                .transpose()?;
            let a = take_path(&mut opts, "--advisories")
                .as_deref()
                .map(read_bounded)
                .transpose()?;
            let result = analyze_with_advisories(
                Inputs {
                    case_id: &case,
                    headers: h.as_deref(),
                    browser: b.as_deref(),
                    indicators: i.as_deref(),
                },
                a.as_deref(),
            )?;
            let data = match format.as_str() {
                "json" => json(&result)?,
                "markdown" => report::markdown(&result),
                "html" => report::html(&result),
                "csv" => report::csv(&result),
                _ => return Err("unsupported format"),
            };
            (data, take_path(&mut opts, "--output"), 0)
        }
        Some("compare") => {
            let mut opts = options(args, &["--before", "--after", "--output"])?;
            let before = read_exact(
                &required_file(&mut opts, "--before")?,
                snapshot::MAX_REPORT_BYTES,
            )?;
            let before = snapshot::parse(before.strip_prefix('\u{feff}').unwrap_or(&before))?;
            let after = read_exact(
                &required_file(&mut opts, "--after")?,
                snapshot::MAX_REPORT_BYTES,
            )?;
            let after = snapshot::parse(after.strip_prefix('\u{feff}').unwrap_or(&after))?;
            (
                json(&compare::compare(&before, &after)?)?,
                take_path(&mut opts, "--output"),
                0,
            )
        }
        Some("receipt") => {
            let mut opts = options(args, &["--report", "--output"])?;
            let input = read_exact(
                &required_file(&mut opts, "--report")?,
                snapshot::MAX_REPORT_BYTES,
            )?;
            (
                json(&receipt::create(&input)?)?,
                take_path(&mut opts, "--output"),
                0,
            )
        }
        Some("verify") => {
            let mut opts = options(args, &["--report", "--sha256", "--output"])?;
            let hash = take_text(&mut opts, "--sha256")?.ok_or("missing expected SHA-256")?;
            let input = read_exact(
                &required_file(&mut opts, "--report")?,
                snapshot::MAX_REPORT_BYTES,
            )?;
            let verified = receipt::verify(&input, &hash)?;
            (
                json(&serde_json::json!({"schema":1,"verified":verified}))?,
                take_path(&mut opts, "--output"),
                u8::from(!verified),
            )
        }
        _ => return Err("unknown command; see --help"),
    };
    Ok(Output { data, path, code })
}
fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_none() || args.peek().is_some_and(|x| x == "--help" || x == "-h") {
        print!("{HELP}");
        return std::process::ExitCode::SUCCESS;
    }
    match dispatch(args) {
        Ok(Output {
            data: mut output,
            path,
            code,
        }) => {
            if !output.ends_with('\n') {
                output.push('\n');
            }
            let written = if let Some(path) = path {
                validate_path(&path).and_then(|_| {
                    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)
                        .map_err(|_| "cannot create new output file (existing files are not overwritten)")?;
                    file.write_all(output.as_bytes()).and_then(|_| file.flush())
                        .map_err(|_| "cannot complete output file")
                })
            } else {
                io::stdout()
                    .lock()
                    .write_all(output.as_bytes())
                    .map_err(|_| "cannot write report")
            };
            match written {
                Ok(()) => std::process::ExitCode::from(code),
                Err(e) => {
                    eprintln!("auditglass: {e}");
                    std::process::ExitCode::FAILURE
                }
            }
        }
        Err(e) => {
            eprintln!("auditglass: {e}");
            std::process::ExitCode::from(2)
        }
    }
}
