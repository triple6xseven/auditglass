#![forbid(unsafe_code)]
use auditglass_desktop::connections;
use std::path::PathBuf;

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!(
            "auditglass-connections --i-own-host [--dns LOCAL_JSON]\nRead-only one-shot own-host connection table. Timestamp is observation time; DNS evidence is not a site visit. No packets or network lookups."
        );
        return std::process::ExitCode::SUCCESS;
    }
    let (mut consent, mut dns) = (false, None);
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--i-own-host") if !consent => consent = true,
            Some("--dns") if dns.is_none() && i + 1 < args.len() => {
                i += 1;
                dns = Some(PathBuf::from(&args[i]));
            }
            _ => {
                eprintln!("invalid or duplicate option; see --help");
                return std::process::ExitCode::from(2);
            }
        }
        i += 1;
    }
    if !consent {
        eprintln!("confirm own-host authorization");
        return std::process::ExitCode::from(2);
    }
    let result = (|| -> Result<String, &'static str> {
        let snapshot = connections::snapshot()?;
        let evidence = if let Some(path) = dns {
            let input =
                auditglass::artifact::read_text(&path, auditglass::scope::MAX_ARTIFACT_BYTES)?;
            connections::correlate_dns(&input, &snapshot)?
        } else {
            Vec::new()
        };
        serde_json::to_string_pretty(
            &serde_json::json!({"schema":1,"snapshot":snapshot,"dns_evidence":evidence}),
        )
        .map_err(|_| "cannot serialize connection metadata")
    })();
    match result {
        Ok(text) => {
            println!("{text}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("auditglass-connections: {e}");
            std::process::ExitCode::from(2)
        }
    }
}
