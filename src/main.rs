#![forbid(unsafe_code)]
use auditglass::{
    Inputs, analyze_with_advisories, artifact, assets,
    bundle::{self, BundlePaths, Kind, SlotInput},
    cases::{self, CasePaths},
    catalog, compare, config, exploit_refs, imports,
    plan::Profile,
    plan_io::{self, PlanPaths},
    receipt, report, review_run, sca, scope, snapshot, source_review, sql_review, web_evidence,
    web_evidence_diff,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

const HELP: &str = concat!(
    "AuditGlass 0.18 — local defensive web evidence analysis\n",
    "  auditglass audit --case CASE [--headers FILE] [--browser FILE] [--indicators FILE] [--advisories FILE] [--format json|markdown|html|csv] [--output FILE]\n",
    "  auditglass compare --before FILE --after FILE [--output FILE]\n",
    "  auditglass web-evidence --case CASE [--capture ID FILE | --missing ID]... [--output FILE]\n",
    "  auditglass web-evidence-compare --before FILE --after FILE [--output FILE]\n",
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
    "  auditglass bundle-build --case CASE [--map FILE] [--slot ID source|config ROUTE|- FILE]... [--output FILE]\n",
    "  auditglass bundle-compare --before FILE --after FILE [--output FILE]\n",
    "  auditglass review-run --case CASE [--map FILE] [--reuse RUN] --input ID source|config FORMAT ROUTE|- FILE ... [--output FILE]\n",
    "  auditglass review-bundle --run FILE [--output FILE]\n",
    "  auditglass sca --case CASE [--ecosystem npm|cargo] --lock FILE --osv FILE_OR_DIRECTORY [--output FILE]\n",
    "  auditglass sca-retest --case CASE [--ecosystem npm|cargo] --before LOCK --after LOCK --osv FILE_OR_DIRECTORY [--output FILE]\n",
    "  auditglass config-review --format dockerfile|kubernetes|npm-lock|cargo-metadata --input FILE [--output FILE]\n",
    "  auditglass mcp  (local stdio, read-only evidence analysis)\n",
    "All inputs are local UTF-8 files (BOM accepted); no network, credentials or command execution.\n",
    "SCA matches locked npm or crates.io dependencies against supplied local OSV metadata only; it performs no registry queries, installation or runtime assessment.\n",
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

// Repeated evidence selections have multiple values. Keep paths OS-native
// and distinguish missing values from other options before reading files.
fn evidence_file(value: Option<OsString>) -> Result<PathBuf, &'static str> {
    let value = value.ok_or("missing evidence file argument")?;
    if value.is_empty() || value.as_encoded_bytes().starts_with(b"-") {
        return Err("invalid evidence file argument");
    }
    Ok(PathBuf::from(value))
}

fn evidence_text(value: Option<OsString>) -> Result<String, &'static str> {
    let value = value.ok_or("missing evidence text argument")?;
    value
        .into_string()
        .map_err(|_| "invalid evidence text argument")
}

fn evidence_id(value: Option<OsString>) -> Result<String, &'static str> {
    let id = evidence_text(value)?;
    scope::validate_case_id(&id)?;
    Ok(id)
}

fn evidence_kind(value: Option<OsString>) -> Result<Kind, &'static str> {
    let name = evidence_text(value)?;
    Kind::ALL
        .into_iter()
        .find(|kind| kind.name() == name)
        .ok_or("unsupported evidence kind")
}

fn evidence_route(value: Option<OsString>) -> Result<Option<String>, &'static str> {
    match evidence_text(value)? {
        route if route == "-" => Ok(None),
        route if scope::export_route_allowed(&route) => Ok(Some(route)),
        _ => Err("evidence route must be a route label or -"),
    }
}

struct BuildBundleArgs {
    case_id: String,
    paths: BundlePaths,
    output: Option<PathBuf>,
}

fn bundle_build_args(
    mut args: impl Iterator<Item = OsString>,
) -> Result<BuildBundleArgs, &'static str> {
    let mut case_id = None;
    let mut paths = BundlePaths::default();
    let mut output = None;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--case") if case_id.is_none() => {
                case_id = Some(evidence_id(args.next())?);
            }
            Some("--map") if paths.map.is_none() => paths.map = Some(evidence_file(args.next())?),
            Some("--output") if output.is_none() => output = Some(evidence_file(args.next())?),
            Some("--slot") => {
                if paths.slots.len() >= bundle::MAX_SLOTS {
                    return Err("bundle slot limit exceeded");
                }
                let id = evidence_id(args.next())?;
                if paths.slots.iter().any(|slot| slot.id == id) {
                    return Err("duplicate bundle slot id");
                }
                let kind = evidence_kind(args.next())?;
                let route = evidence_route(args.next())?;
                let file = evidence_file(args.next())?;
                paths.slots.push(SlotInput {
                    id,
                    kind,
                    route,
                    file,
                });
            }
            _ => return Err("unknown or duplicate bundle option; see --help"),
        }
    }
    let case_id = case_id.ok_or("missing case id")?;
    if paths.map.is_none() {
        if paths.slots.is_empty() {
            return Err("select a map or at least one bundle slot");
        }
        if paths.slots.iter().any(|slot| slot.route.is_some()) {
            return Err("bundle route associations require a map");
        }
    }
    Ok(BuildBundleArgs {
        case_id,
        paths,
        output,
    })
}

struct CompareBundleArgs {
    before: PathBuf,
    after: PathBuf,
    output: Option<PathBuf>,
}

fn bundle_compare_args(
    args: impl Iterator<Item = OsString>,
) -> Result<CompareBundleArgs, &'static str> {
    let mut opts = options(args, &["--before", "--after", "--output"])?;
    let before = evidence_file(opts.remove("--before"))?;
    let after = evidence_file(opts.remove("--after"))?;
    let output = opts
        .remove("--output")
        .map(|value| evidence_file(Some(value)))
        .transpose()?;
    Ok(CompareBundleArgs {
        before,
        after,
        output,
    })
}

struct ReviewRunArgs {
    case_id: String,
    paths: review_run::Paths,
    output: Option<PathBuf>,
}

fn review_run_args(
    mut args: impl Iterator<Item = OsString>,
) -> Result<ReviewRunArgs, &'static str> {
    let mut case_id = None;
    let mut paths = review_run::Paths::default();
    let mut output = None;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--case") if case_id.is_none() => case_id = Some(evidence_id(args.next())?),
            Some("--map") if paths.map.is_none() => paths.map = Some(evidence_file(args.next())?),
            Some("--reuse") if paths.prior.is_none() => {
                paths.prior = Some(evidence_file(args.next())?)
            }
            Some("--output") if output.is_none() => output = Some(evidence_file(args.next())?),
            Some("--input") => {
                if paths.inputs.len() >= bundle::MAX_SLOTS {
                    return Err("review input limit exceeded");
                }
                let id = evidence_id(args.next())?;
                if paths.inputs.iter().any(|entry| entry.id == id) {
                    return Err("duplicate review input id");
                }
                let kind = evidence_kind(args.next())?;
                // The core validates the kind/format combination against the
                // current analyzer registry before opening any selected file.
                let format = evidence_text(args.next())?;
                let route = evidence_route(args.next())?;
                let file = evidence_file(args.next())?;
                paths.inputs.push(review_run::Input {
                    id,
                    kind,
                    format,
                    route,
                    file,
                });
            }
            _ => return Err("unknown or duplicate review option; see --help"),
        }
    }
    let case_id = case_id.ok_or("missing case id")?;
    if paths.inputs.is_empty() {
        return Err("select at least one review input");
    }
    if paths.map.is_none() && paths.inputs.iter().any(|entry| entry.route.is_some()) {
        return Err("review route associations require a map");
    }
    Ok(ReviewRunArgs {
        case_id,
        paths,
        output,
    })
}

fn web_evidence_args(
    mut args: impl Iterator<Item = OsString>,
) -> Result<(web_evidence::Report, Option<PathBuf>), &'static str> {
    let mut case = None;
    let mut output = None;
    let mut paths = BTreeMap::new();
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--case") if case.is_none() => case = Some(evidence_id(args.next())?),
            Some("--output") if output.is_none() => output = Some(evidence_file(args.next())?),
            Some("--capture" | "--missing") => {
                if paths.len() >= web_evidence::MAX_CAPTURES {
                    return Err("too many web evidence capture labels");
                }
                let id = evidence_id(args.next())?;
                let path = if flag == "--capture" {
                    Some(evidence_file(args.next())?)
                } else {
                    None
                };
                if paths.insert(id, path).is_some() {
                    return Err("duplicate capture label");
                }
            }
            _ => return Err("unknown or duplicate web evidence option; see --help"),
        }
    }
    let case = case.ok_or("missing case id")?;
    let mut data = Vec::with_capacity(paths.len());
    for (id, path) in paths {
        let text = path
            .as_deref()
            .map(|path| artifact::read_text(path, web_evidence::MAX_CAPTURE_BYTES))
            .transpose()?;
        data.push((id, text));
    }
    let inputs: Vec<_> = data
        .iter()
        .map(|(id, headers)| web_evidence::Input {
            id,
            headers: headers.as_deref(),
        })
        .collect();
    Ok((web_evidence::analyze(&case, &inputs)?, output))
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
        Some("sca") => {
            let mut opts = options(
                args,
                &["--case", "--ecosystem", "--lock", "--osv", "--output"],
            )?;
            let ecosystem = match take_text(&mut opts, "--ecosystem")? {
                Some(name) => sca::Ecosystem::from_cli(&name).ok_or("unsupported SCA ecosystem")?,
                None => sca::Ecosystem::Npm,
            };
            let case = evidence_id(opts.remove("--case"))?;
            let lock = evidence_file(opts.remove("--lock"))?;
            let database = evidence_file(opts.remove("--osv"))?;
            let output = opts
                .remove("--output")
                .map(|value| evidence_file(Some(value)))
                .transpose()?;
            let result = sca::audit_for(ecosystem, &case, &lock, &database)?;
            (json(&result)?, output, 0)
        }
        Some("sca-retest") => {
            let mut opts = options(
                args,
                &[
                    "--case",
                    "--ecosystem",
                    "--before",
                    "--after",
                    "--osv",
                    "--output",
                ],
            )?;
            let ecosystem = match take_text(&mut opts, "--ecosystem")? {
                Some(name) => sca::Ecosystem::from_cli(&name).ok_or("unsupported SCA ecosystem")?,
                None => sca::Ecosystem::Npm,
            };
            let case = evidence_id(opts.remove("--case"))?;
            let before = evidence_file(opts.remove("--before"))?;
            let after = evidence_file(opts.remove("--after"))?;
            let database = evidence_file(opts.remove("--osv"))?;
            let output = opts
                .remove("--output")
                .map(|value| evidence_file(Some(value)))
                .transpose()?;
            let result = sca::retest(ecosystem, &case, &before, &after, &database)?;
            (json(&result)?, output, 0)
        }
        Some("review-run") => {
            let args = review_run_args(args)?;
            let result = review_run::run(&args.case_id, &args.paths)?;
            // A completed invocation can contain failed entries. Preserve the
            // entire run report, but signal incomplete review to the caller.
            (json(&result)?, args.output, u8::from(result.failed > 0))
        }
        Some("review-bundle") => {
            let mut opts = options(args, &["--run", "--output"])?;
            let input = evidence_file(opts.remove("--run"))?;
            let output = opts
                .remove("--output")
                .map(|value| evidence_file(Some(value)))
                .transpose()?;
            let result = review_run::read_report(&input)?;
            (json(&review_run::to_bundle(&result)?)?, output, 0)
        }
        Some("bundle-build") => {
            let args = bundle_build_args(args)?;
            let result = bundle::build_paths(&args.case_id, &args.paths)?;
            (json(&result)?, args.output, 0)
        }
        Some("bundle-compare") => {
            let args = bundle_compare_args(args)?;
            let before = bundle::read_bundle(&args.before)?;
            let after = bundle::read_bundle(&args.after)?;
            (json(&bundle::compare(&before, &after)?)?, args.output, 0)
        }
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
        Some("web-evidence") => {
            let (report, output) = web_evidence_args(args)?;
            (json(&report)?, output, 0)
        }
        Some("web-evidence-compare") => {
            let mut opts = options(args, &["--before", "--after", "--output"])?;
            let before = artifact::read_exact(
                &required_file(&mut opts, "--before")?,
                web_evidence_diff::MAX_REPORT_BYTES,
            )?;
            let after = artifact::read_exact(
                &required_file(&mut opts, "--after")?,
                web_evidence_diff::MAX_REPORT_BYTES,
            )?;
            (
                json(&web_evidence_diff::compare(&before, &after)?)?,
                take_path(&mut opts, "--output"),
                0,
            )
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

#[cfg(test)]
mod bundle_cli_args {
    use super::*;

    fn build(args: &[&str]) -> Result<BuildBundleArgs, &'static str> {
        bundle_build_args(args.iter().map(OsString::from))
    }

    fn compare(args: &[&str]) -> Result<CompareBundleArgs, &'static str> {
        bundle_compare_args(args.iter().map(OsString::from))
    }

    #[test]
    fn repeatable_slot_arguments_preserve_explicit_associations_and_native_paths() {
        let parsed = build(&[
            "--slot",
            "src",
            "source",
            "/owned#/client",
            "źródło.json",
            "--case",
            "audit-1",
            "--output",
            "wynik.json",
            "--slot",
            "cfg",
            "config",
            "-",
            "./--config.json",
            "--map",
            "map.json",
        ])
        .unwrap();
        assert_eq!(parsed.case_id, "audit-1");
        assert_eq!(parsed.paths.map, Some(PathBuf::from("map.json")));
        assert_eq!(parsed.output, Some(PathBuf::from("wynik.json")));
        assert_eq!(parsed.paths.slots.len(), 2);
        assert_eq!(parsed.paths.slots[0].id, "src");
        assert_eq!(parsed.paths.slots[0].kind, Kind::Source);
        assert_eq!(
            parsed.paths.slots[0].route.as_deref(),
            Some("/owned#/client")
        );
        assert_eq!(parsed.paths.slots[0].file, PathBuf::from("źródło.json"));
        assert_eq!(parsed.paths.slots[1].id, "cfg");
        assert_eq!(parsed.paths.slots[1].kind, Kind::Config);
        assert_eq!(parsed.paths.slots[1].route, None);
        assert_eq!(parsed.paths.slots[1].file, PathBuf::from("./--config.json"));
        assert!(build(&["--case", "map-only", "--map", "map.json"]).is_ok());
    }

    #[test]
    fn malformed_build_arguments_reject_before_artifact_access() {
        for args in [
            vec![],
            vec!["--case", "audit"],
            vec!["--map", "map.json"],
            vec!["--case", "audit", "--map", "--output"],
            vec!["--case", "audit", "--map", ""],
            vec!["--case", "audit", "--map", "map.json", "--case", "other"],
            vec![
                "--case",
                "audit",
                "--map",
                "map.json",
                "--map",
                "duplicate.json",
            ],
            vec![
                "--case", "audit", "--map", "map.json", "--output", "a.json", "--output", "b.json",
            ],
            vec!["--case", "audit", "--slot", "s", "source", "-"],
            vec![
                "--case",
                "audit",
                "--slot",
                "s",
                "unknown",
                "-",
                "result.json",
            ],
            vec![
                "--case",
                "audit",
                "--slot",
                "s",
                "source",
                "relative",
                "result.json",
            ],
            vec![
                "--case",
                "audit",
                "--slot",
                "s",
                "source",
                "/not-associated",
                "result.json",
            ],
            vec!["--case", "audit", "--slot", "s", "source", "-", "--output"],
            vec![
                "--case", "audit", "--slot", "s", "source", "-", "a.json", "--slot", "s", "config",
                "-", "b.json",
            ],
            vec![
                "--case",
                "audit",
                "--slot",
                "bad/id",
                "source",
                "-",
                "result.json",
            ],
            vec!["--case", "audit", "--map", "map.json", "unexpected"],
        ] {
            assert!(build(&args).is_err());
        }
        let mut args = vec!["--case".to_owned(), "audit".to_owned()];
        for i in 0..bundle::MAX_SLOTS {
            args.extend([
                "--slot".to_owned(),
                format!("slot-{i}"),
                "source".to_owned(),
                "-".to_owned(),
                "result.json".to_owned(),
            ]);
        }
        assert_eq!(
            bundle_build_args(args.iter().map(OsString::from))
                .unwrap()
                .paths
                .slots
                .len(),
            bundle::MAX_SLOTS
        );
        args.extend(["--slot", "overflow", "source", "-", "result.json"].map(str::to_owned));
        assert!(bundle_build_args(args.iter().map(OsString::from)).is_err());
    }

    #[test]
    fn compare_validates_both_paths_and_optional_output_before_reads() {
        let parsed = compare(&[
            "--after",
            "after.json",
            "--output",
            "delta.json",
            "--before",
            "before.json",
        ])
        .unwrap();
        assert_eq!(parsed.before, PathBuf::from("before.json"));
        assert_eq!(parsed.after, PathBuf::from("after.json"));
        assert_eq!(parsed.output, Some(PathBuf::from("delta.json")));
        for args in [
            vec![],
            vec!["--before", "before.json"],
            vec!["--before", "before.json", "--after", ""],
            vec!["--before", "--after", "--output", "unused.json"],
            vec![
                "--before",
                "a.json",
                "--after",
                "b.json",
                "--after",
                "duplicate.json",
            ],
            vec![
                "--before", "a.json", "--after", "b.json", "--output", "--before",
            ],
            vec![
                "--before",
                "a.json",
                "--after",
                "b.json",
                "--case",
                "unexpected",
            ],
        ] {
            assert!(compare(&args).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_bundle_file_arguments_may_be_non_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let native = OsString::from_vec(vec![b'a', 0xff, b'.', b'j']);
        let mut args = ["--case", "audit", "--slot", "src", "source", "-"]
            .map(OsString::from)
            .to_vec();
        args.push(native.clone());
        let parsed = bundle_build_args(args.into_iter()).unwrap();
        assert_eq!(parsed.paths.slots[0].file, PathBuf::from(native.clone()));
        assert!(bundle_build_args(vec![OsString::from("--case"), native].into_iter()).is_err());
    }

    #[test]
    fn review_run_reuses_evidence_admission_for_mixed_inputs_and_prior() {
        let args = [
            "--input",
            "src",
            "source",
            "python",
            "/owned#/client",
            "źródło prywatne.py",
            "--case",
            "audit-1",
            "--reuse",
            "prior.json",
            "--map",
            "map.json",
            "--input",
            "cfg",
            "config",
            "dockerfile",
            "-",
            "Dockerfile",
            "--output",
            "run.json",
        ];
        let parsed = review_run_args(args.map(OsString::from).into_iter()).unwrap();
        assert_eq!(parsed.case_id, "audit-1");
        assert_eq!(parsed.paths.prior, Some(PathBuf::from("prior.json")));
        assert_eq!(parsed.paths.map, Some(PathBuf::from("map.json")));
        assert_eq!(parsed.paths.inputs.len(), 2);
        assert_eq!(parsed.paths.inputs[0].kind, Kind::Source);
        assert_eq!(parsed.paths.inputs[0].format, "python");
        assert_eq!(
            parsed.paths.inputs[0].route.as_deref(),
            Some("/owned#/client")
        );
        assert_eq!(
            parsed.paths.inputs[0].file,
            PathBuf::from("źródło prywatne.py")
        );
        assert_eq!(parsed.paths.inputs[1].kind, Kind::Config);
        assert_eq!(parsed.paths.inputs[1].format, "dockerfile");
        assert_eq!(parsed.paths.inputs[1].route, None);
        assert_eq!(parsed.output, Some(PathBuf::from("run.json")));
        for malformed in [
            "--case audit --map map.json", // even a map-only run requires an input
            "--case audit --reuse prior.json --reuse other.json",
            "--case audit --input src source python -",
            "--case audit --input src source python - --output",
            "--case audit --input src source python /route file.py",
            "--case audit --map map.json --input src source python /a/../b file.py",
            "--case audit --input src source python - file.py --input src config dockerfile - Dockerfile",
        ] {
            assert!(
                review_run_args(malformed.split_ascii_whitespace().map(OsString::from)).is_err()
            );
        }
        assert!(matches!(
            dispatch(
                "review-run --case audit --input src source unknown - untouched.txt"
                    .split_ascii_whitespace()
                    .map(OsString::from)
            ),
            Err("unsupported review format")
        ));
    }
}
