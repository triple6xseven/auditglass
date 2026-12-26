#![forbid(unsafe_code)]
use auditglass_desktop::crawler::{self, Options};
use std::{
    io::{self, Write},
    process::ExitCode,
    sync::atomic::AtomicBool,
};

fn execute() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!(
            "auditglass-crawl --i-own-target --port PORT [--path /] [--pages 32] [--depth 4]\nInventory HTML navigation on your own http://127.0.0.1 development site. Output JSON to stdout."
        );
        return Ok(());
    }
    let mut options = Options {
        port: 0,
        path: "/".into(),
        max_pages: crawler::MAX_PAGES,
        max_depth: crawler::MAX_DEPTH,
        owned: false,
    };
    let mut seen = std::collections::HashSet::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if !seen.insert(arg.as_str()) {
            return Err("duplicate option");
        }
        match arg.as_str() {
            "--i-own-target" => options.owned = true,
            "--port" => {
                options.port = iter
                    .next()
                    .and_then(|v| v.parse().ok())
                    .ok_or("invalid port")?
            }
            "--path" => options.path = iter.next().ok_or("missing path")?.clone(),
            "--pages" => {
                options.max_pages = iter
                    .next()
                    .and_then(|v| v.parse().ok())
                    .ok_or("invalid page budget")?
            }
            "--depth" => {
                options.max_depth = iter
                    .next()
                    .and_then(|v| v.parse().ok())
                    .ok_or("invalid depth budget")?
            }
            _ => return Err("unknown option; use --help"),
        }
    }
    let report = crawler::run(&options, &AtomicBool::new(false))?;
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, &report).map_err(|_| "cannot write JSON")?;
    out.write_all(b"\n").map_err(|_| "cannot write JSON")
}
fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("auditglass-crawl: {e}");
            ExitCode::FAILURE
        }
    }
}
