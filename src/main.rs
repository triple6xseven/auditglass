#![forbid(unsafe_code)]
use auditglass::{Inputs, analyze, report, scope};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const HELP: &str = "AuditGlass 0.1 — local defensive web evidence analysis\nUsage: auditglass audit --case CASE [--headers FILE] [--browser FILE] [--indicators FILE] [--format json|markdown|html|csv] [--output FILE]\nAll inputs are local UTF-8 files (BOM accepted); no network, credentials or command execution. Supply at least one artifact.\n";

#[derive(Default)]
struct Args {
    case: Option<String>,
    headers: Option<PathBuf>,
    browser: Option<PathBuf>,
    indicators: Option<PathBuf>,
    format: Option<String>,
    output: Option<PathBuf>,
}
fn set<T>(slot: &mut Option<T>, value: T) -> Result<(), &'static str> {
    if slot.is_some() {
        return Err("duplicate option");
    }
    *slot = Some(value);
    Ok(())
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
fn read_bounded(path: &Path) -> Result<String, &'static str> {
    validate_path(path)?;
    // Preflight rejects FIFOs and symlinks before opening; verify the opened handle too.
    // The operator must choose a trusted local directory, not an adversarial filesystem.
    let before = std::fs::symlink_metadata(path).map_err(|_| "cannot inspect artifact")?;
    if !before.is_file() || before.len() > scope::MAX_ARTIFACT_BYTES as u64 {
        return Err("artifact is not a bounded regular file");
    }
    let f = std::fs::File::open(path).map_err(|_| "cannot open local artifact")?;
    let meta = f.metadata().map_err(|_| "cannot inspect artifact")?;
    if !meta.is_file() || meta.len() > scope::MAX_ARTIFACT_BYTES as u64 {
        return Err("artifact is not a bounded regular file");
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    f.take(scope::MAX_ARTIFACT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read local artifact")?;
    scope::validate_artifact(&bytes, scope::MAX_ARTIFACT_BYTES)?;
    let text = String::from_utf8(bytes).map_err(|_| "invalid UTF-8 artifact")?;
    Ok(match text.strip_prefix('\u{feff}') {
        Some(s) => s.to_owned(),
        None => text,
    })
}
fn parse(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<Args, &'static str> {
    if args.next().as_deref() != Some(std::ffi::OsStr::new("audit")) {
        return Err("expected audit command; see --help");
    }
    let mut parsed = Args::default();
    while let Some(flag) = args.next() {
        let v = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--case") => set(
                &mut parsed.case,
                v.into_string().map_err(|_| "invalid case id")?,
            )?,
            Some("--headers") => set(&mut parsed.headers, v.into())?,
            Some("--browser") => set(&mut parsed.browser, v.into())?,
            Some("--indicators") => set(&mut parsed.indicators, v.into())?,
            Some("--output") => set(&mut parsed.output, v.into())?,
            Some("--format") => set(
                &mut parsed.format,
                v.into_string().map_err(|_| "invalid format")?,
            )?,
            _ => return Err("unknown option; see --help"),
        }
    }
    Ok(parsed)
}
fn run(parsed: Args) -> Result<(String, Option<PathBuf>), &'static str> {
    let case = parsed.case.as_deref().ok_or("missing case id")?;
    scope::validate_case_id(case)?;
    let format = parsed.format.as_deref().unwrap_or("json");
    if !matches!(format, "json" | "markdown" | "html" | "csv") {
        return Err("unsupported format");
    }
    let h = parsed.headers.as_deref().map(read_bounded).transpose()?;
    let b = parsed.browser.as_deref().map(read_bounded).transpose()?;
    let i = parsed.indicators.as_deref().map(read_bounded).transpose()?;
    let result = analyze(Inputs {
        case_id: case,
        headers: h.as_deref(),
        browser: b.as_deref(),
        indicators: i.as_deref(),
    })?;
    let output = match format {
        "json" => serde_json::to_string_pretty(&result).map_err(|_| "cannot serialize report"),
        "markdown" => Ok(report::markdown(&result)),
        "html" => Ok(report::html(&result)),
        "csv" => Ok(report::csv(&result)),
        _ => Err("unsupported format"),
    }?;
    Ok((output, parsed.output))
}
fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_none() || args.peek().is_some_and(|x| x == "--help" || x == "-h") {
        print!("{HELP}");
        return std::process::ExitCode::SUCCESS;
    }
    match parse(args).and_then(run) {
        Ok((mut output, path)) => {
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
                Ok(()) => std::process::ExitCode::SUCCESS,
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
