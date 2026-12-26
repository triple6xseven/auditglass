#![forbid(unsafe_code)]
use auditglass::{
    Inputs, analyze_with_advisories, artifact, assets,
    cases::{self, CasePaths},
    catalog, compare, config, exploit_refs, imports,
    plan::Profile,
    plan_io::{self, PlanPaths},
    receipt, report, scope, snapshot, source_review, sql_review,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

const HELP: &str = concat!(
    "AuditGlass 0.11 — local defensive web evidence analysis\n",
    "  auditglass audit --case CASE [--headers FILE] [--browser FILE] [--indicators FILE] [--advisories FILE] [--format json|markdown|html|csv] [--output FILE]\n",
    "  auditglass compare --before FILE --after FILE [--output FILE]\n",
    "  auditglass receipt --report FILE [--output FILE]\n",
    "  auditglass verify --report FILE --sha256 HASH [--output FILE]\n",
    "  auditglass assets --inventory FILE [--asset LABEL] [--port PORT] [--transport tcp|udp] [--product TEXT] [--observed-after UNIX_SECONDS] [--output FILE]\n",
    "  auditglass assets-compare --before FILE --after FILE [--output FILE]\n",
    "  auditglass catalog [--output FILE]\n",
    "  auditglass source-review --language python|javascript|typescript|tsx|java|php --source FILE [--output FILE]\n",
    "  auditglass sql-review --source PYTHON_FILE [--output FILE]\n",
    "  auditglass references --metadata CSV --cves CVE_LIST [--output FILE]\n",
    "  auditglass plan --case CASE --profile web|code|inventory|full [--headers FILE] [--browser FILE] [--indicators FILE] [--advisories FILE] [--source FILE] [--metadata CSV] [--cves CVE_LIST] [--assets FILE] [--output FILE]\n",
    "  auditglass import --format cyclonedx|trivy|sarif|zap --report FILE [--output FILE]\n",
    "  auditglass case-build --case CASE [--plan FILE] [--cyclonedx FILE] [--trivy FILE] [--sarif FILE] [--zap FILE] [--output FILE]\n",
    "  auditglass case-compare --before FILE --after FILE [--output FILE]\n",
    "  auditglass config-review --format dockerfile|kubernetes|npm-lock|cargo-metadata --input FILE [--output FILE]\n",
    "  auditglass mcp  (local stdio, read-only evidence analysis)\n",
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

fn read_bounded(path: &Path) -> Result<String, &'static str> {
    artifact::read_text(path, scope::MAX_ARTIFACT_BYTES)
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
        Some("config-review") => {
            let mut opts = options(args, &["--format", "--input", "--output"])?;
            let name = take_text(&mut opts, "--format")?.ok_or("missing configuration format")?;
            let format = config::Format::ALL
                .into_iter()
                .find(|f| f.name() == name)
                .ok_or("unsupported configuration format")?;
            let path = required_file(&mut opts, "--input")?;
            let source = artifact::read_exact(&path, config::MAX_CONFIG_BYTES)?;
            let result = config::parse(format, &source)?;
            (json(&result)?, take_path(&mut opts, "--output"), 0)
        }
        Some("source-review") => {
            let mut opts = options(args, &["--language", "--source", "--output"])?;
            let name = take_text(&mut opts, "--language")?.ok_or("missing source language")?;
            let language = source_review::Language::ALL
                .into_iter()
                .find(|f| f.name() == name)
                .ok_or("unsupported source language")?;
            let path = required_file(&mut opts, "--source")?;
            let source = artifact::read_exact(&path, source_review::MAX_SOURCE_BYTES)?;
            let result = source_review::review(language, &source)?;
            (json(&result)?, take_path(&mut opts, "--output"), 0)
        }
        Some("case-build") => {
            let mut opts = options(
                args,
                &[
                    "--case",
                    "--plan",
                    "--cyclonedx",
                    "--trivy",
                    "--sarif",
                    "--zap",
                    "--output",
                ],
            )?;
            let case = take_text(&mut opts, "--case")?.ok_or("missing case id")?;
            let plan = take_path(&mut opts, "--plan");
            let mut external = Vec::new();
            let mut expected = Vec::new();
            for f in ["cyclonedx", "sarif", "trivy", "zap"] {
                if let Some(p) = take_path(&mut opts, &format!("--{f}")) {
                    external.push(p);
                    expected.push(f);
                }
            }
            let result =
                cases::build_paths_expected(&case, &CasePaths { plan, external }, &expected)?;
            (json(&result)?, take_path(&mut opts, "--output"), 0)
        }
        Some("case-compare") => {
            let mut opts = options(args, &["--before", "--after", "--output"])?;
            let before = cases::read_case(&required_file(&mut opts, "--before")?)?;
            let after = cases::read_case(&required_file(&mut opts, "--after")?)?;
            (
                json(&cases::compare(&before, &after)?)?,
                take_path(&mut opts, "--output"),
                0,
            )
        }
        Some("import") => {
            let mut opts = options(args, &["--format", "--report", "--output"])?;
            let name = take_text(&mut opts, "--format")?.ok_or("missing report format")?;
            let format = imports::Format::ALL
                .into_iter()
                .find(|f| f.name() == name)
                .ok_or("unsupported report format")?;
            let path = required_file(&mut opts, "--report")?;
            let text = artifact::read_text(&path, imports::MAX_IMPORT_BYTES)?;
            let report = imports::parse(format, &text)?;
            (json(&report)?, take_path(&mut opts, "--output"), 0)
        }
        Some("plan") => {
            let mut opts = options(
                args,
                &[
                    "--case",
                    "--profile",
                    "--headers",
                    "--browser",
                    "--indicators",
                    "--advisories",
                    "--source",
                    "--metadata",
                    "--cves",
                    "--assets",
                    "--output",
                ],
            )?;
            let case = take_text(&mut opts, "--case")?.ok_or("missing case id")?;
            scope::validate_case_id(&case)?;
            let profile_name = take_text(&mut opts, "--profile")?.ok_or("missing profile")?;
            let profile = Profile::ALL
                .into_iter()
                .find(|p| p.name() == profile_name)
                .ok_or("unknown profile")?;
            let cv = if profile.includes("cve-references") {
                take_text(&mut opts, "--cves")?.unwrap_or_default()
            } else {
                String::new()
            };
            if cv.len() > 16384 {
                return Err("CVE list too large");
            }
            let cves = cv
                .split(|ch: char| ch.is_ascii_whitespace() || ch == ',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let paths = PlanPaths {
                headers: take_path(&mut opts, "--headers"),
                browser: take_path(&mut opts, "--browser"),
                indicators: take_path(&mut opts, "--indicators"),
                advisories: take_path(&mut opts, "--advisories"),
                source: take_path(&mut opts, "--source"),
                metadata: take_path(&mut opts, "--metadata"),
                assets: take_path(&mut opts, "--assets"),
                cves,
            };
            let result = plan_io::run_paths(&case, profile, &paths, &mut |_| true)?;
            (json(&result)?, take_path(&mut opts, "--output"), 0)
        }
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
            let before = artifact::read_exact(
                &required_file(&mut opts, "--before")?,
                snapshot::MAX_REPORT_BYTES,
            )?;
            let before = snapshot::parse(before.strip_prefix('\u{feff}').unwrap_or(&before))?;
            let after = artifact::read_exact(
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
            let input = artifact::read_exact(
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
            let input = artifact::read_exact(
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
        Some("assets") => {
            let mut opts = options(
                args,
                &[
                    "--inventory",
                    "--asset",
                    "--port",
                    "--transport",
                    "--product",
                    "--observed-after",
                    "--output",
                ],
            )?;
            let inventory =
                assets::parse(&read_bounded(&required_file(&mut opts, "--inventory")?)?)?;
            let port = take_text(&mut opts, "--port")?
                .map(|s| s.parse::<u16>().map_err(|_| "invalid port"))
                .transpose()?;
            let observed_after = take_text(&mut opts, "--observed-after")?
                .map(|s| {
                    s.parse::<u64>()
                        .map_err(|_| "invalid observation timestamp")
                })
                .transpose()?;
            let filter = assets::Filter {
                port,
                transport: take_text(&mut opts, "--transport")?,
                product: take_text(&mut opts, "--product")?,
                asset: take_text(&mut opts, "--asset")?,
                observed_after,
            };
            let records = assets::search(&inventory, &filter)?;
            (
                json(
                    &serde_json::json!({"schema":1,"case_id":inventory.case_id,"summary":assets::summarize(&inventory),"matching":records.len(),"records":records}),
                )?,
                take_path(&mut opts, "--output"),
                0,
            )
        }
        Some("assets-compare") => {
            let mut opts = options(args, &["--before", "--after", "--output"])?;
            let before = assets::parse(&read_bounded(&required_file(&mut opts, "--before")?)?)?;
            let after = assets::parse(&read_bounded(&required_file(&mut opts, "--after")?)?)?;
            (
                json(&assets::compare(&before, &after)?)?,
                take_path(&mut opts, "--output"),
                0,
            )
        }
        Some("catalog") => {
            let mut opts = options(args, &["--output"])?;
            (
                json(&serde_json::json!({"schema":1,"rules":catalog::RULES}))?,
                take_path(&mut opts, "--output"),
                0,
            )
        }
        Some("sql-review") => {
            let mut opts = options(args, &["--source", "--output"])?;
            let source = read_bounded(&required_file(&mut opts, "--source")?)?;
            let result = sql_review::review(&source)?;
            (json(&result)?, take_path(&mut opts, "--output"), 0)
        }
        Some("references") => {
            let mut opts = options(args, &["--metadata", "--cves", "--output"])?;
            let cves = take_text(&mut opts, "--cves")?.ok_or("explicit CVE list required")?;
            if cves.len() > 16384 {
                return Err("CVE list too large");
            }
            let ids: Vec<String> = cves
                .split(|ch: char| ch.is_ascii_whitespace() || ch == ',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            let input = artifact::read_text(
                &required_file(&mut opts, "--metadata")?,
                exploit_refs::MAX_METADATA_BYTES,
            )?;
            let result = exploit_refs::correlate(&input, &ids)?;
            (json(&result)?, take_path(&mut opts, "--output"), 0)
        }
        _ => return Err("unknown command; see --help"),
    };
    Ok(Output { data, path, code })
}
// Consume one bounded newline-delimited message; on oversize discard no further
// data and close the session. No unbounded read_line allocation.
fn mcp_stdio() -> io::Result<()> {
    const MAX_LINE: usize = 1024 * 1024;
    let (mut input, mut out) = (io::stdin().lock(), io::stdout().lock());
    let mut line = Vec::new();
    loop {
        line.clear();
        let mut eof = false;
        loop {
            let bytes = input.fill_buf()?;
            if bytes.is_empty() {
                eof = true;
                break;
            }
            let len = bytes
                .iter()
                .position(|&b| b == b'\n')
                .map_or(bytes.len(), |i| i + 1);
            if line.len().saturating_add(len) > MAX_LINE {
                writeln!(
                    out,
                    "{}",
                    serde_json::json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Message exceeds transport limit"}})
                )?;
                out.flush()?;
                return Ok(());
            }
            line.extend_from_slice(&bytes[..len]);
            let newline = bytes[len - 1] == b'\n';
            input.consume(len);
            if newline {
                break;
            }
        }
        if line.is_empty() && eof {
            return Ok(());
        }
        let response = match serde_json::from_slice::<serde_json::Value>(&line) {
            Ok(request) => auditglass::mcp::handle(request),
            Err(_) => Some(
                serde_json::json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}),
            ),
        };
        if let Some(response) = response {
            writeln!(
                out,
                "{}",
                serde_json::to_string(&response).map_err(io::Error::other)?
            )?;
            out.flush()?;
        }
        if eof {
            return Ok(());
        }
    }
}

fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_none() || args.peek().is_some_and(|x| x == "--help" || x == "-h") {
        print!("{HELP}");
        return std::process::ExitCode::SUCCESS;
    }
    if args.peek().is_some_and(|x| x == "mcp") {
        args.next();
        if args.next().is_some() {
            eprintln!("auditglass: mcp does not accept arguments");
            return std::process::ExitCode::from(2);
        }
        return if mcp_stdio().is_ok() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        };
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
                artifact::write_new(&path, output.as_bytes())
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
