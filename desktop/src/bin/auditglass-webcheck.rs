#![forbid(unsafe_code)]
use auditglass_desktop::live::{self, LiveRequest, ProbeMethod};
fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!(
            "auditglass-webcheck --i-own-target --url HTTPS_URL [--get]\nOne manual security-header check; HTTP allowed only for a numeric loopback lab. No redirects, credentials or body inspection."
        );
        return std::process::ExitCode::SUCCESS;
    }
    let mut authorized = false;
    let mut url = None;
    let mut method = ProbeMethod::Head;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--i-own-target" if !authorized => authorized = true,
            "--url" if url.is_none() && i + 1 < args.len() => {
                i += 1;
                url = Some(args[i].clone());
            }
            "--get" if method == ProbeMethod::Head => method = ProbeMethod::Get,
            _ => {
                eprintln!("invalid or duplicate option; see --help");
                return std::process::ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(url) = url else {
        eprintln!("explicit URL required");
        return std::process::ExitCode::from(2);
    };
    match live::check(LiveRequest {
        url,
        method,
        authorized,
    }) {
        Ok(r) => {
            let value = serde_json::json!({"schema":1,"status":r.status,"elapsed_ms":r.elapsed_ms,"https":r.https,"method":if method==ProbeMethod::Head {"HEAD"}else{"GET"},"findings":r.findings});
            match serde_json::to_string_pretty(&value) {
                Ok(text) => {
                    println!("{text}");
                    std::process::ExitCode::SUCCESS
                }
                Err(_) => std::process::ExitCode::from(1),
            }
        }
        Err(e) => {
            eprintln!("auditglass-webcheck: {e}");
            std::process::ExitCode::from(2)
        }
    }
}
