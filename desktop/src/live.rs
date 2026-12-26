//! Single, explicitly authorized desktop HTTP header observation.
//!
//! No target discovery, authentication, cookies, redirect, body consumption,
//! request payload, proxy, replay or repeated probes. GET (when chosen) may
//! still cause behavior on the server and bytes can arrive in the transport
//! buffer with headers; the application never asks for or examines a body.

use auditglass::Finding;
use std::{
    fmt,
    fmt::Write as _,
    time::{Duration, Instant},
};
use ureq::http::{HeaderMap, HeaderValue};
use url::Url;

const MAX_URL_BYTES: usize = 2048;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADER_LINE: usize = 8 * 1024;
const MAX_FIELDS: usize = 256;
const TIMEOUT: Duration = Duration::from_secs(10);

// Exactly the fields consumed by auditglass::headers::analyze. Everything
// else, including Location and any authentication challenge, is discarded.
const HEADER_NAMES: &[&str] = &[
    "strict-transport-security",
    "x-content-type-options",
    "content-type",
    "content-security-policy",
    "content-security-policy-report-only",
    "x-frame-options",
    "referrer-policy",
    "set-cookie",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProbeMethod {
    #[default]
    Head,
    Get,
}

#[derive(Clone, PartialEq, Eq)]
pub struct LiveRequest {
    pub url: String,
    pub method: ProbeMethod,
    pub authorized: bool,
}

// Do not expose the supplied URL even if a future caller debugs a typed job.
// Operators must still avoid secrets in paths or other submitted material.
impl fmt::Debug for LiveRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveRequest")
            .field("url", &"<omitted>")
            .field("method", &self.method)
            .field("authorized", &self.authorized)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveResult {
    pub status: u16,
    /// Wall time through receipt of response headers, not body load time.
    pub elapsed_ms: u64,
    pub https: bool,
    pub method: ProbeMethod,
    pub findings: Vec<Finding>,
}

fn authority_parts(authority: &str) -> Option<(&str, Option<&str>)> {
    let (host, tail) = if authority.starts_with('[') {
        let end = authority.find(']')? + 1;
        authority.split_at(end)
    } else {
        authority.split_at(authority.find(':').unwrap_or(authority.len()))
    };
    if host.is_empty() || host.contains('@') || host.contains('%') {
        return None;
    }
    let port = if tail.is_empty() {
        None
    } else {
        let port = tail.strip_prefix(':')?;
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().ok()? == 0
        {
            return None;
        }
        Some(port)
    };
    Some((host, port))
}

fn admitted_url(request: &LiveRequest) -> Result<Url, &'static str> {
    if !request.authorized {
        return Err("confirm authorization before making a header request");
    }
    let raw = &request.url;
    if raw.is_empty()
        || raw.len() > MAX_URL_BYTES
        || !raw.is_ascii()
        || raw.bytes().any(|b| {
            b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'?' | b'#' | b'\\')
        })
    {
        return Err("use a bounded ASCII URL without a query, fragment or control characters");
    }
    let (scheme, address) = raw
        .split_once("://")
        .ok_or("an absolute HTTP(S) URL is required")?;
    if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")) {
        return Err("only HTTPS or a numeric loopback HTTP laboratory is supported");
    }
    let boundary = address.find('/').unwrap_or(address.len());
    let (authority, path) = address.split_at(boundary);
    let (raw_host, _) = authority_parts(authority).ok_or("invalid host or port")?;
    // A conservative simple-path subset: no encoded bytes, path parameters or
    // normalization into another path. This operation is not a request editor.
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
        || path.split('/').any(|part| matches!(part, "." | ".."))
        || path.contains("//")
    {
        return Err("use a simple unencoded path without traversal or parameters");
    }
    let parsed = Url::parse(raw).map_err(|_| "invalid HTTP(S) URL")?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.port() == Some(0)
    {
        return Err("userinfo, query, fragment and invalid ports are not supported");
    }
    // Require canonical host spelling so WHATWG numeric aliases or other host
    // normalization cannot silently select a different endpoint.
    if !parsed
        .host_str()
        .is_some_and(|host| host.eq_ignore_ascii_case(raw_host))
    {
        return Err("use canonical host spelling");
    }
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if matches!(raw_host, "127.0.0.1" | "[::1]") => Ok(parsed),
        _ => Err("plain HTTP is permitted only for an exact 127.0.0.1 or [::1] laboratory"),
    }
}

fn token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Validate the pair boundary without retaining the name/value and preserve
/// only flags understood by the existing offline cookie diagnostics.
fn sanitized_cookie(value: &str) -> Result<String, &'static str> {
    let mut parts = value.split(';');
    let pair = parts.next().unwrap_or_default();
    if !matches!(pair.find('='), Some(i) if i > 0 && !pair[..i].trim().is_empty()
        && pair[..i].trim().bytes().all(token))
    {
        return Err("invalid cookie field boundary");
    }
    let mut secure = false;
    let mut http_only = false;
    let mut same_site = None;
    for attr in parts {
        let (key, val) = attr.trim().split_once('=').unwrap_or((attr.trim(), ""));
        match key.trim() {
            key if key.eq_ignore_ascii_case("secure") => secure = true,
            key if key.eq_ignore_ascii_case("httponly") => http_only = true,
            key if key.eq_ignore_ascii_case("samesite") => {
                let v = val.trim();
                // Preserve the last flag's semantics in the existing analyzer,
                // but never keep an unrecognized attribute's original value.
                same_site = Some(if v.eq_ignore_ascii_case("strict") {
                    "Strict"
                } else if v.eq_ignore_ascii_case("lax") {
                    "Lax"
                } else if v.eq_ignore_ascii_case("none") {
                    "None"
                } else {
                    "Invalid"
                });
            }
            _ => {}
        }
    }
    let mut safe = String::from("sample=omitted");
    if secure {
        safe.push_str("; Secure");
    }
    if http_only {
        safe.push_str("; HttpOnly");
    }
    if let Some(policy) = same_site {
        safe.push_str("; SameSite=");
        safe.push_str(policy);
    }
    Ok(safe)
}

fn validated_value<'a>(name: &str, value: &'a HeaderValue) -> Result<&'a str, &'static str> {
    let value = value
        .to_str()
        .map_err(|_| "invalid relevant response header encoding")?;
    if name.len() + 2 + value.len() > MAX_HEADER_LINE
        || value
            .bytes()
            .any(|b| !b.is_ascii() || (b.is_ascii_control() && b != b'\t'))
    {
        return Err("invalid or oversized relevant response header");
    }
    Ok(value)
}

fn safe_header_block(status: u16, headers: &HeaderMap) -> Result<String, &'static str> {
    if !(200..=599).contains(&status) {
        return Err("a final HTTP response status is required");
    }
    // The local analyzer uses only the status number, not the reason phrase
    // or protocol version, and receives no response body.
    let mut block = format!("HTTP/1.1 {status}\n");
    let mut count = 0;
    for &name in HEADER_NAMES {
        for raw in headers.get_all(name).iter() {
            count += 1;
            if count > MAX_FIELDS {
                return Err("too many relevant response headers");
            }
            let value = validated_value(name, raw)?;
            if name == "set-cookie" {
                let cookie = sanitized_cookie(value)?;
                writeln!(block, "{name}: {cookie}").unwrap();
            } else {
                writeln!(block, "{name}: {value}").unwrap();
            }
            if block.len() >= MAX_HEADER_BYTES {
                return Err("relevant response headers exceed their budget");
            }
        }
    }
    block.push('\n');
    Ok(block)
}

/// One direct, manually selected header observation of an authorized URL.
/// Never logs a URL, transport error, header content, or body.
pub fn check(request: LiveRequest) -> Result<LiveResult, &'static str> {
    let url = admitted_url(&request)?;
    let method = request.method;
    let https = url.scheme() == "https";
    drop(request);

    // One fresh agent; ureq's packaged rustls feature uses WebPKI roots and
    // normal hostname verification, without client certificate or cookie
    // features. Explicitly override the default proxy environment behavior.
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .https_only(https)
            .proxy(None)
            .max_redirects(0)
            .save_redirect_history(false)
            .http_status_as_error(false)
            .timeout_global(Some(TIMEOUT))
            .timeout_resolve(Some(Duration::from_secs(5)))
            .timeout_connect(Some(TIMEOUT))
            .max_response_header_size(MAX_HEADER_BYTES)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .user_agent("AuditGlass/0.3")
            .accept_encoding("")
            .build(),
    );
    let start = Instant::now();
    let builder = match method {
        ProbeMethod::Head => agent.head(url.as_str()),
        ProbeMethod::Get => agent.get(url.as_str()),
    };
    // Connection: close also avoids a subsequent operation reusing this
    // socket. ureq's only request loop is redirect following, disabled above.
    let observed = builder.header("Connection", "close").call();
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let result = observed
        .map_err(|_| "unable to obtain response headers")
        .and_then(|response| {
            let status = response.status().as_u16();
            let block = safe_header_block(status, response.headers())?;
            // No Body API is ever invoked. Drop the whole response immediately.
            drop(response);
            let findings = auditglass::headers::analyze(&block)
                .map_err(|_| "unable to assess bounded response headers")?;
            Ok(LiveResult {
                status,
                elapsed_ms,
                https,
                method,
                findings,
            })
        });
    agent.shutdown();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        thread,
    };

    fn request(url: &str, method: ProbeMethod, authorized: bool) -> LiveRequest {
        LiveRequest {
            url: url.into(),
            method,
            authorized,
        }
    }

    fn listen() -> TcpListener {
        TcpListener::bind(("127.0.0.1", 0)).unwrap()
    }

    fn local_url(listener: &TcpListener) -> String {
        format!("http://{}/review", listener.local_addr().unwrap())
    }

    fn wait_connection(listener: &TcpListener) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let start = Instant::now();
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    return stream;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && start.elapsed() < Duration::from_secs(3) =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(_) => panic!("local synthetic request not received"),
            }
        }
    }

    fn read_request(stream: &mut TcpStream) -> String {
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = Vec::new();
        let mut buf = [0; 1024];
        while !bytes.ends_with(b"\r\n\r\n") {
            let n = stream.read(&mut buf).unwrap();
            assert!(n > 0 && bytes.len() + n <= 8192);
            bytes.extend_from_slice(&buf[..n]);
        }
        String::from_utf8(bytes).unwrap()
    }

    fn assert_no_connection(listener: &TcpListener) {
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    fn assert_credential_free(raw: &str) {
        let header_text = raw.to_ascii_lowercase();
        assert!(!header_text.lines().any(|l| l.starts_with("authorization:")
            || l.starts_with("proxy-authorization:")
            || l.starts_with("cookie:")));
        assert!(header_text.contains("connection: close"));
    }

    #[test]
    fn rejects_before_io_and_admits_only_explicit_transport() {
        let listener = listen();
        let url = local_url(&listener);
        assert!(check(request(&url, ProbeMethod::Head, false)).is_err());
        assert_no_connection(&listener);
        for bad in [
            "http://example.test/",
            "http://localhost/",
            "http://127.1/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://127.0.0.1./",
            "http://[0:0:0:0:0:0:0:1]/",
            "http://127.0.0.1.example.test/",
            "https://@example.test/",
            "https://user:secret@example.test/",
            "https://example.test/?secret=x",
            "https://example.test/#secret",
            "https://example.test/\n",
            "https://example.test/a%0d",
            "https://example.test/a/../b",
            "https://example.test//evil",
            "https://example.test:0/",
            "https://example.test:/",
            "ftp://example.test/",
            "https:\\\\example.test/",
        ] {
            assert!(
                admitted_url(&request(bad, ProbeMethod::Head, true)).is_err(),
                "{bad}"
            );
        }
        assert!(
            admitted_url(&request(
                &format!("https://example.test/{}", "a".repeat(MAX_URL_BYTES)),
                ProbeMethod::Head,
                true
            ))
            .is_err()
        );
        assert!(
            admitted_url(&request(
                "https://example.test/review",
                ProbeMethod::Head,
                true
            ))
            .is_ok()
        );
        assert!(
            admitted_url(&request(
                "http://[::1]:8080/review",
                ProbeMethod::Head,
                true
            ))
            .is_ok()
        );
        assert!(admitted_url(&request(&url, ProbeMethod::Head, true)).is_ok());
        assert!(
            !format!(
                "{:?}",
                request("https://example.test/secret", ProbeMethod::Head, true)
            )
            .contains("secret")
        );
    }

    #[test]
    fn header_admission_and_cookie_placeholder_preserve_flags_not_secrets() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "location",
            HeaderValue::from_static("https://example.test/private"),
        );
        headers.insert("content-type", HeaderValue::from_static("text/html"));
        headers.append(
            "set-cookie",
            HeaderValue::from_static(
                "secret-cookie=private-value; Secure; HttpOnly; SameSite=Lax; Path=/private",
            ),
        );
        headers.append(
            "set-cookie",
            HeaderValue::from_static("another=hidden; SameSite=Invalid-secret"),
        );
        let block = safe_header_block(200, &headers).unwrap();
        assert!(block.contains("sample=omitted; Secure; HttpOnly; SameSite=Lax"));
        assert!(block.contains("sample=omitted; SameSite=Invalid"));
        for secret in [
            "secret-cookie",
            "private-value",
            "another",
            "hidden",
            "Invalid-secret",
            "/private",
            "location",
        ] {
            assert!(!block.contains(secret));
        }
        let findings = auditglass::headers::analyze(&block).unwrap();
        assert!(findings.iter().any(|f| f.id == "cookie.secure"));
        assert!(findings.iter().any(|f| f.id == "cookie.samesite"));
        headers.insert("x-frame-options", HeaderValue::from_bytes(&[0x80]).unwrap());
        assert!(safe_header_block(200, &headers).is_err());
        headers.insert(
            "x-frame-options",
            HeaderValue::from_str(&"X".repeat(MAX_HEADER_LINE)).unwrap(),
        );
        assert!(safe_header_block(200, &headers).is_err());
        headers.remove("x-frame-options");
        headers.insert("set-cookie", HeaderValue::from_static("unparsed"));
        assert!(safe_header_block(200, &headers).is_err());
    }

    #[test]
    fn head_is_exactly_one_request_and_does_not_follow_redirect() {
        let destination = listen();
        let origin = listen();
        let url = local_url(&origin);
        let location = local_url(&destination);
        let count_witness = origin.try_clone().unwrap();
        let worker = thread::spawn(move || {
            let mut stream = wait_connection(&origin);
            let raw = read_request(&mut stream);
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Type: text/html\r\nSet-Cookie: synthetic=private-value; SameSite=None\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).unwrap();
            raw
        });
        let result = check(request(&url, ProbeMethod::Head, true)).unwrap();
        let raw = worker.join().unwrap();
        assert!(raw.starts_with("HEAD /review HTTP/1.1\r\n"));
        assert_credential_free(&raw);
        assert_eq!(result.status, 302);
        assert_eq!(result.method, ProbeMethod::Head);
        assert!(!result.https);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.id == "cookie.none-insecure")
        );
        assert!(!format!("{result:?}").contains("private-value"));
        assert_no_connection(&destination);
        assert_no_connection(&count_witness);
    }

    #[test]
    fn explicit_get_returns_headers_without_waiting_for_a_body() {
        let origin = listen();
        let url = local_url(&origin);
        let worker = thread::spawn(move || {
            let mut stream = wait_connection(&origin);
            let raw = read_request(&mut stream);
            // Announce a large body but do not send it. Holding the socket
            // open witnesses that the check does not try to download it.
            stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n").unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut b = [0; 1];
            assert!(
                match stream.read(&mut b) {
                    Ok(0) => true,
                    Err(e) => matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ),
                    Ok(_) => false,
                },
                "client did not close the header-only operation"
            );
            raw
        });
        let result = check(request(&url, ProbeMethod::Get, true)).unwrap();
        assert_eq!(result.status, 404);
        let raw = worker.join().unwrap();
        assert!(raw.starts_with("GET /review HTTP/1.1\r\n"));
        assert_credential_free(&raw);
    }

    #[test]
    fn interrupted_request_does_not_retry() {
        let origin = listen();
        let url = local_url(&origin);
        let count_witness = origin.try_clone().unwrap();
        let worker = thread::spawn(move || {
            let mut stream = wait_connection(&origin);
            read_request(&mut stream)
            // Drop socket without response.
        });
        let result = check(request(&url, ProbeMethod::Head, true));
        assert_eq!(result, Err("unable to obtain response headers"));
        assert!(
            worker
                .join()
                .unwrap()
                .starts_with("HEAD /review HTTP/1.1\r\n")
        );
        assert_no_connection(&count_witness);
    }
}
