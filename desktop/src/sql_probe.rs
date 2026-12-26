//! Fixed benign-input differential check for an explicitly authorized local
//! HTTP lab. This does not discover endpoints, construct SQL, use credentials,
//! inspect bodies, send exploit payloads, or establish SQL injection.

use serde::Serialize;
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};
use url::{Host, Url};

const MAX_URL_BYTES: usize = 1024;
const MAX_PARAMETER_BYTES: usize = 32;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);

// Exactly the finite, ordinary names in tasks/sql_lab_acceptance.py.
// No caller-controlled value, payload grammar, or generated variants.
const FIXTURES: [(&str, &str); 4] = [
    ("plain_match", "Sample Alex"),
    ("ordinary_apostrophe", "Sample O'Connor"),
    ("unicode_match", "Sample Łucja"),
    ("plain_absent", "Sample Morgan"),
];

const LIMITATION: &str = "Only fixed benign inputs and response status were assessed. An ordinary-input status difference is not proof of SQL injection or its cause. Elapsed time is through receipt of headers, not a timing attack result. Bodies, data, and exploitability were not examined.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaseResult {
    pub label: &'static str,
    pub status: u16,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SqlProbeReport {
    pub schema: u32,
    pub cases: Vec<CaseResult>,
    pub input_handling_differs: bool,
    pub limitation: &'static str,
}

fn admitted_url(raw: &str, parameter: &str, authorized: bool) -> Result<Url, &'static str> {
    if !authorized {
        return Err("confirm authorization before making a local fixture check");
    }
    if parameter.is_empty()
        || parameter.len() > MAX_PARAMETER_BYTES
        || !parameter
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("parameter must contain 1 to 32 ASCII letters, digits or underscores");
    }
    if raw.len() > MAX_URL_BYTES
        || !raw.is_ascii()
        || raw.bytes().any(|b| {
            b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'?' | b'#' | b'\\')
        })
    {
        return Err("use a bounded ASCII URL without a query, fragment or control characters");
    }
    let raw = raw
        .strip_prefix("http://")
        .ok_or("only numeric loopback HTTP is supported")?;
    let boundary = raw.find('/').ok_or("an explicit simple path is required")?;
    let (authority, path) = raw.split_at(boundary);
    // Canonical raw spelling guards against URL normalization of numeric host
    // aliases and requires an explicit nonzero port, including port 80.
    let (ipv6, port_text) = if let Some(port) = authority.strip_prefix("127.0.0.1:") {
        (false, port)
    } else if let Some(port) = authority.strip_prefix("[::1]:") {
        (true, port)
    } else {
        return Err("only exact 127.0.0.1 or [::1] with an explicit port is supported");
    };
    if port_text.is_empty()
        || !port_text.bytes().all(|b| b.is_ascii_digit())
        || port_text.starts_with('0')
    {
        return Err("use a canonical, explicit nonzero TCP port");
    }
    let port = port_text.parse::<u16>().map_err(|_| "invalid TCP port")?;
    if port == 0 {
        return Err("use a nonzero TCP port");
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
        || path.contains("//")
        || path.split('/').any(|part| matches!(part, "." | ".."))
    {
        return Err("use a simple unencoded path without traversal or parameters");
    }
    let url = Url::parse(&format!("http://{raw}")).map_err(|_| "invalid loopback HTTP URL")?;
    let exact_host = match url.host() {
        Some(Host::Ipv4(ip)) if !ipv6 => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) if ipv6 => ip == Ipv6Addr::LOCALHOST,
        _ => false,
    };
    if !exact_host
        || url.scheme() != "http"
        || url.port_or_known_default() != Some(port)
        || url.path() != path
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("invalid or normalized loopback endpoint");
    }
    Ok(url)
}

fn observe(url: &Url) -> Result<(u16, u64), &'static str> {
    // A fresh non-pooling agent for each of the four requests. No proxy,
    // cookie feature, redirect, saved redirect chain, URL userinfo, or retry.
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .proxy(None)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .save_redirect_history(false)
            .http_status_as_error(false)
            .timeout_global(Some(REQUEST_TIMEOUT))
            .timeout_resolve(Some(REQUEST_TIMEOUT))
            .timeout_connect(Some(REQUEST_TIMEOUT))
            .max_response_header_size(MAX_HEADER_BYTES)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .user_agent("AuditGlass/0.4")
            .accept_encoding("")
            .build(),
    );
    let started = Instant::now();
    let result = agent.get(url.as_str()).header("Connection", "close").call();
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let status = result
        .map(|response| {
            let code = response.status().as_u16();
            // The application never invokes a body or header-value API.
            // Transport buffering can contain bytes arriving with headers;
            // dropping the response closes the header-only operation.
            drop(response);
            code
        })
        .map_err(|_| "unable to obtain local fixture response headers");
    agent.shutdown();
    status.map(|code| (code, elapsed_ms))
}

/// Four sequential, explicitly authorized GET requests on one numeric
/// loopback endpoint and one named parameter. The value choices are fixed,
/// URL-encoded ordinary text. No external targets, payload options, retries,
/// redirect, error/body content or full URL reach the returned report.
pub fn check(url: &str, parameter: &str, authorized: bool) -> Result<SqlProbeReport, &'static str> {
    let base = admitted_url(url, parameter, authorized)?;
    let mut cases = Vec::with_capacity(FIXTURES.len());
    for (label, value) in FIXTURES {
        let mut endpoint = base.clone();
        endpoint.query_pairs_mut().append_pair(parameter, value);
        let (status, elapsed_ms) = observe(&endpoint)?;
        cases.push(CaseResult {
            label,
            status,
            elapsed_ms,
        });
    }
    let is_success = |status| (200..300).contains(&status);
    // Deliberately narrow observed rule: the ordinary plain-name baseline
    // succeeds, while the ordinary apostrophe case is not 2xx. This is not
    // a causal attribution to SQL or any alternative parser.
    let input_handling_differs = is_success(cases[0].status) && !is_success(cases[1].status);
    Ok(SqlProbeReport {
        schema: 1,
        cases,
        input_handling_differs,
        limitation: LIMITATION,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{ErrorKind, Read, Write},
        net::{TcpListener, TcpStream},
        thread,
    };

    fn local_listener() -> TcpListener {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
    }

    fn local_url(listener: &TcpListener) -> String {
        format!("http://{}/fixture", listener.local_addr().unwrap())
    }

    fn accept_bounded(listener: &TcpListener) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let start = Instant::now();
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(REQUEST_TIMEOUT)).unwrap();
                    stream.set_write_timeout(Some(REQUEST_TIMEOUT)).unwrap();
                    return stream;
                }
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock && start.elapsed() < REQUEST_TIMEOUT =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => panic!("missing local synthetic request"),
            }
        }
    }

    fn request_headers(stream: &mut TcpStream) -> String {
        let mut raw = Vec::new();
        let mut buffer = [0; 1024];
        while !raw.ends_with(b"\r\n\r\n") {
            let count = stream.read(&mut buffer).unwrap();
            assert!(count > 0 && raw.len() + count <= 8192);
            raw.extend_from_slice(&buffer[..count]);
        }
        String::from_utf8(raw).unwrap()
    }

    fn no_connection(listener: &TcpListener) {
        listener.set_nonblocking(true).unwrap();
        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    }

    fn assert_request(raw: &str, value: &str) {
        let line = raw.lines().next().unwrap();
        let target = line
            .strip_prefix("GET ")
            .unwrap()
            .strip_suffix(" HTTP/1.1")
            .unwrap();
        let parsed = Url::parse(&format!("http://127.0.0.1:1{target}")).unwrap();
        assert_eq!(parsed.path(), "/fixture");
        let pairs = parsed.query_pairs().collect::<Vec<_>>();
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, "name");
        assert_eq!(pairs[0].1, value);
        let lower = raw.to_ascii_lowercase();
        assert!(lower.contains("\r\nconnection: close\r\n"));
        assert!(!lower.lines().any(|line| line.starts_with("authorization:")
            || line.starts_with("proxy-authorization:")
            || line.starts_with("cookie:")));
    }

    #[test]
    fn exact_loopback_and_parameter_validation_precedes_io() {
        let witness = local_listener();
        let url = local_url(&witness);
        assert!(check(&url, "name", false).is_err());
        for parameter in ["", "a-b", "name[]", "name&x", "námé", "x/y", "x y"] {
            assert!(check(&url, parameter, true).is_err());
        }
        assert!(check(&url, &"a".repeat(33), true).is_err());
        assert!(check(&format!("{url}?name=x"), "name", true).is_err());
        no_connection(&witness);
        // Nonlocal candidates are tested only through the pure admission
        // function, so even a validation regression cannot contact one.
        for bad in [
            "https://127.0.0.1:443/fixture",
            "http://example.test:80/fixture",
            "http://localhost:80/fixture",
            "http://127.1:80/fixture",
            "http://2130706433:80/fixture",
            "http://127.0.0.1.example.test:80/fixture",
            "http://127.0.0.1:80.evil/fixture",
            "http://127.0.0.1/fixture",
            "http://127.0.0.1:0/fixture",
            "http://127.0.0.1:001/fixture",
            "http://127.0.0.1:65536/fixture",
            "http://127.0.0.1:80",
            "http://127.0.0.1:80/fixture#x",
            "http://127.0.0.1:80/../fixture",
            "http://127.0.0.1:80//fixture",
            "http://127.0.0.1:80/%2f",
            "http://127.0.0.1:80/a;b",
            "http://name:secret@127.0.0.1:80/fixture",
            "http://[0:0:0:0:0:0:0:1]:80/fixture",
            "http://[::ffff:127.0.0.1]:80/fixture",
        ] {
            assert!(admitted_url(bad, "name", true).is_err());
        }
        assert!(admitted_url("http://[::1]:8080/fixture", "name", true).is_ok());
        assert!(admitted_url("http://127.0.0.1:80/", "_field", true).is_ok());
        assert!(admitted_url(&url, &"a".repeat(32), true).is_ok());
    }

    fn run_synthetic(statuses: [u16; 4]) -> SqlProbeReport {
        let origin = local_listener();
        let destination = local_listener();
        let redirect = local_url(&destination);
        let endpoint = local_url(&origin);
        let witness = origin.try_clone().unwrap();
        let worker = thread::spawn(move || {
            for ((_, value), status) in FIXTURES.into_iter().zip(statuses) {
                let mut stream = accept_bounded(&origin);
                assert_request(&request_headers(&mut stream), value);
                // Headers only: a body is announced but withheld. A client
                // trying to load it would time out instead of returning 4 cases.
                write!(
                    stream,
                    "HTTP/1.1 {status} Fixture\r\nLocation: {redirect}\r\nSet-Cookie: synthetic=PRIVATE_TEST_VALUE\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n"
                ).unwrap();
                stream.flush().unwrap();
                let mut byte = [0; 1];
                assert!(
                    match stream.read(&mut byte) {
                        Ok(0) => true,
                        Err(e) => matches!(
                            e.kind(),
                            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                        ),
                        Ok(_) => false,
                    },
                    "the header-only client did not close the socket"
                );
            }
        });
        let result = check(&endpoint, "name", true).unwrap();
        worker.join().unwrap();
        no_connection(&destination);
        no_connection(&witness);
        let json = serde_json::to_string(&result).unwrap();
        for prohibited in [
            "PRIVATE_TEST_VALUE",
            "127.0.0.1",
            "Sample Alex",
            "O'Connor",
            "Łucja",
            "Sample Morgan",
        ] {
            assert!(!json.contains(prohibited));
        }
        assert_eq!(result.schema, 1);
        assert_eq!(
            result
                .cases
                .iter()
                .map(|case| case.label)
                .collect::<Vec<_>>(),
            FIXTURES.map(|(label, _)| label)
        );
        assert_eq!(
            result
                .cases
                .iter()
                .map(|case| case.status)
                .collect::<Vec<_>>(),
            statuses
        );
        result
    }

    #[test]
    fn four_exact_benign_inputs_no_redirect_body_or_credential_carryover() {
        assert!(run_synthetic([200, 302, 200, 200]).input_handling_differs);
        assert!(!run_synthetic([200, 201, 200, 200]).input_handling_differs);
        assert!(!run_synthetic([404, 422, 200, 200]).input_handling_differs);
    }

    #[test]
    fn interruption_aborts_without_retry_or_other_cases() {
        let origin = local_listener();
        let endpoint = local_url(&origin);
        let witness = origin.try_clone().unwrap();
        let worker = thread::spawn(move || {
            let mut stream = accept_bounded(&origin);
            assert_request(&request_headers(&mut stream), FIXTURES[0].1);
            // Drop the socket before returning headers.
        });
        assert_eq!(
            check(&endpoint, "name", true),
            Err("unable to obtain local fixture response headers")
        );
        worker.join().unwrap();
        no_connection(&witness);
    }
}
