#![forbid(unsafe_code)]
use auditglass_desktop::sql_probe;
fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!(
            "auditglass-sqlcheck --i-own-target --url http://127.0.0.1:PORT/PATH --parameter NAME\nFour fixed benign text inputs to an explicitly authorized loopback endpoint. No arbitrary payloads; status-only input handling comparison, not proof of SQL injection."
        );
        return std::process::ExitCode::SUCCESS;
    }
    let (mut authorized, mut url, mut parameter) = (false, None, None);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--i-own-target" if !authorized => authorized = true,
            "--url" if url.is_none() && i + 1 < args.len() => {
                i += 1;
                url = Some(args[i].as_str());
            }
            "--parameter" if parameter.is_none() && i + 1 < args.len() => {
                i += 1;
                parameter = Some(args[i].as_str());
            }
            _ => {
                eprintln!("invalid or duplicate option; see --help");
                return std::process::ExitCode::from(2);
            }
        }
        i += 1;
    }
    let (Some(url), Some(parameter)) = (url, parameter) else {
        eprintln!("explicit URL and parameter required");
        return std::process::ExitCode::from(2);
    };
    match sql_probe::check(url, parameter, authorized) {
        Ok(r) => match serde_json::to_string_pretty(&r) {
            Ok(text) => {
                println!("{text}");
                std::process::ExitCode::SUCCESS
            }
            Err(_) => std::process::ExitCode::FAILURE,
        },
        Err(e) => {
            eprintln!("auditglass-sqlcheck: {e}");
            std::process::ExitCode::from(2)
        }
    }
}
