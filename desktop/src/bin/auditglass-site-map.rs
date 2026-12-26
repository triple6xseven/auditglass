#![forbid(unsafe_code)]
use auditglass_desktop::site_map::{self, Export, Options};
use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
    sync::atomic::AtomicBool,
};

fn text(value: Option<std::ffi::OsString>) -> Result<String, &'static str> {
    value
        .ok_or("missing argument")?
        .into_string()
        .map_err(|_| "invalid UTF-8 argument")
}

fn execute() -> Result<(), &'static str> {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|a| a == "--help") {
        args.next();
        if args.next().is_some() {
            return Err("unexpected option");
        }
        println!(
            "auditglass-site-map --origin https://example.invalid --entry / --page / index.html [--page /about about.html ...]\nOffline graph of explicitly paired HTML files. JSON to stdout; no network."
        );
        return Ok(());
    }
    let (mut origin, mut entry) = (None, None);
    let mut exports = Vec::new();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--origin") if origin.is_none() => origin = Some(text(args.next())?),
            Some("--entry") if entry.is_none() => entry = Some(text(args.next())?),
            Some("--page") if exports.len() < site_map::MAX_EXPORTS => {
                let route = text(args.next())?;
                let file = PathBuf::from(args.next().ok_or("missing explicit HTML file")?);
                exports.push(Export { route, file });
            }
            _ => return Err("invalid or duplicate option; use --help"),
        }
    }
    let options = Options {
        origin: origin.ok_or("missing offline origin")?,
        entry: entry.ok_or("missing entry route")?,
        exports,
    };
    let report = site_map::run(&options, &AtomicBool::new(false))?;
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, &report).map_err(|_| "cannot write JSON")?;
    out.write_all(b"\n").map_err(|_| "cannot write JSON")
}

fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("auditglass-site-map: {e}");
            ExitCode::FAILURE
        }
    }
}
