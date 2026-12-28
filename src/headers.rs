//! Offline, deliberately bounded review of a single response header block.
//! Findings describe observed configuration, not confirmed vulnerabilities.
//! No raw field, cookie name, cookie value, status reason or origin leaves this module.

use crate::{Finding, Severity};

const MAX_SECTION: usize = 64 * 1024;
const MAX_LINE: usize = 8 * 1024;
const MAX_FIELDS: usize = 256;

fn token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn field<'a>(
    fields: &'a [(&'a str, &'a str)],
    name: &'static str,
) -> impl Iterator<Item = &'a str> {
    fields
        .iter()
        .filter_map(move |(k, v)| k.eq_ignore_ascii_case(name).then_some(*v))
}

fn finding(
    id: &'static str,
    severity: Severity,
    title: &'static str,
    detail: impl Into<String>,
) -> Finding {
    Finding {
        id,
        severity,
        title,
        detail: detail.into(),
    }
}

#[derive(Default)]
struct Cookies {
    no_secure: usize,
    no_http_only: usize,
    no_same_site: usize,
    none_insecure: usize,
    malformed: usize,
    host_prefix: usize,
    secure_prefix: usize,
}

impl Cookies {
    fn observe(&mut self, value: &str) {
        let mut parts = value.split(';');
        // A borrowed name is used only to classify a recognized prefix;
        // never retain or export the name, value, Domain or Path.
        let pair = parts.next().unwrap_or_default();
        let Some((name, _)) = pair.split_once('=') else {
            self.malformed += 1;
            return;
        };
        let name = name.trim();
        if name.is_empty() || !name.bytes().all(token) {
            self.malformed += 1;
            return;
        }
        // RFC6265bis processing recognizes prefixes case-insensitively.
        // This is a conservative declaration check, not a browser simulator.
        let host_prefix = name
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("__Host-"));
        let secure_prefix = name
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("__Secure-"));
        let mut secure = false;
        let mut http_only = false;
        let mut same_site = "";
        let mut domain_declared = false;
        let mut path_count = 0usize;
        let mut root_path = false;
        for attr in parts {
            let (key, v) = attr.trim().split_once('=').unwrap_or((attr.trim(), ""));
            if key.trim().eq_ignore_ascii_case("Secure") {
                secure = true;
            } else if key.trim().eq_ignore_ascii_case("HttpOnly") {
                http_only = true;
            } else if key.trim().eq_ignore_ascii_case("SameSite") {
                same_site = v.trim();
            } else if key.trim().eq_ignore_ascii_case("Domain") {
                domain_declared = true;
            } else if key.trim().eq_ignore_ascii_case("Path") {
                path_count += 1;
                root_path = v.trim() == "/";
            }
        }
        let none = same_site.eq_ignore_ascii_case("None");
        self.no_secure += usize::from(!secure);
        self.no_http_only += usize::from(!http_only);
        self.no_same_site += usize::from(
            !(none
                || same_site.eq_ignore_ascii_case("Strict")
                || same_site.eq_ignore_ascii_case("Lax")),
        );
        self.none_insecure += usize::from(none && !secure);
        self.host_prefix += usize::from(
            host_prefix && (!secure || domain_declared || path_count != 1 || !root_path),
        );
        self.secure_prefix += usize::from(secure_prefix && !secure);
    }
    fn finish(self, out: &mut Vec<Finding>) {
        use Severity::*;
        for (n, id, sev, title, desc) in [
            (
                self.malformed,
                "cookie.unparsed",
                Info,
                "Cookie field not assessed",
                "field(s) lacked a recognized name/value boundary.",
            ),
            (
                self.no_secure,
                "cookie.secure",
                Low,
                "Secure cookie flag absent",
                "cookie field(s) lacked Secure; review the intended transport.",
            ),
            (
                self.no_http_only,
                "cookie.httponly",
                Info,
                "HttpOnly cookie flag absent",
                "cookie field(s) lacked HttpOnly; confirm whether script access is intended.",
            ),
            (
                self.no_same_site,
                "cookie.samesite",
                Info,
                "Explicit SameSite policy absent or invalid",
                "cookie field(s) relied on client defaults; review cross-site requirements.",
            ),
            (
                self.host_prefix,
                "cookie.host-prefix",
                Medium,
                "Review host-prefixed cookie declaration",
                "cookie field(s) did not declare Secure, exactly one Path=/, and no Domain attribute together; review prefix requirements. Actual browser acceptance and transport are not established.",
            ),
            (
                self.secure_prefix,
                "cookie.secure-prefix",
                Medium,
                "Review secure-prefixed cookie declaration",
                "cookie field(s) lacked the required Secure attribute; actual browser acceptance and transport are not established.",
            ),
            (
                self.none_insecure,
                "cookie.none-insecure",
                Medium,
                "SameSite=None without Secure",
                "cookie field(s) declared None without Secure; modern browsers may reject them.",
            ),
        ] {
            if n != 0 {
                out.push(finding(id, sev, title, format!("{n} {desc}")));
            }
        }
    }
}

// Return true for a syntactically valid, nonzero max-age. Parse digit text
// rather than imposing a machine-word limit on the browser's delta-seconds.
fn active_hsts(value: &str) -> bool {
    let mut positive = None;
    for directive in value.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let (key, arg) = directive.split_once('=').unwrap_or((directive, ""));
        if key.trim().eq_ignore_ascii_case("max-age") {
            if positive.is_some() {
                return false;
            }
            let arg = arg.trim();
            let digits = arg
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(arg);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            positive = Some(digits.bytes().any(|b| b != b'0'));
        }
    }
    positive == Some(true)
}

type Fields<'a> = Vec<(&'a str, &'a str)>;

fn parse(input: &str) -> Result<(u16, Fields<'_>), &'static str> {
    if input.len() > MAX_SECTION {
        return Err("Header input exceeds 64 KiB.");
    }
    let mut fields = Vec::new();
    let mut status = 200;
    let mut raw = input;
    for i in 0..=MAX_FIELDS + 1 {
        let (line, tail) = raw
            .split_once('\n')
            .ok_or("Missing blank line at end of header block.")?;
        let line = line.strip_suffix('\r').unwrap_or(line);
        raw = tail;
        if line.len() > MAX_LINE || line.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return Err("Invalid or oversized header line.");
        }
        if line.is_empty() {
            if i == 0 {
                return Err("No header section supplied.");
            }
            if !tail.is_empty() {
                return Err("Only one response header block is accepted; omit the body.");
            }
            return Ok((status, fields));
        }
        if i == 0 && line.starts_with("HTTP/") {
            let mut s = line.split(' ');
            if !matches!(
                s.next(),
                Some("HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/3")
            ) {
                return Err("Unsupported HTTP status line.");
            }
            status = s
                .next()
                .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse().ok())
                .filter(|n| (200..=599).contains(n))
                .ok_or("A final HTTP status is required.")?;
            continue;
        }
        if fields.len() == MAX_FIELDS {
            return Err("Too many header fields.");
        }
        let (key, value) = line.split_once(':').ok_or("Malformed header field.")?;
        if key.is_empty() || !key.bytes().all(token) {
            return Err("Invalid or folded header name.");
        }
        fields.push((key, value.trim_matches([' ', '\t'])));
    }
    Err("Too many header lines.")
}

/// A media type in a Content-Type field must be a concrete type/subtype,
/// not an empty string, arbitrary words, or a media-range wildcard.
fn valid_media_type(mime: &str) -> bool {
    let Some((kind, subtype)) = mime.split_once('/') else {
        return false;
    };
    !kind.is_empty()
        && !subtype.is_empty()
        && !kind.contains('*')
        && !subtype.contains('*')
        && kind.bytes().all(token)
        && subtype.bytes().all(token)
}

/// Review a full header-only UTF-8 capture or a versioned filtered browser
/// projection. The latter explicitly records uncollected or edited evidence,
/// so a privacy omission cannot be interpreted as a missing protection.
pub fn analyze(input: &str) -> Result<Vec<Finding>, &'static str> {
    // File admission already strips exactly one BOM. Do not silently normalize
    // another leading marker here; direct API input must be normalized.
    if input.trim_start().starts_with('{') {
        let projection = crate::header_projection::parse(input)?;
        let mut findings = if projection.limited || projection.edited {
            Vec::new()
        } else {
            let mut observed = analyze_full(&projection.header_text)?;
            observed.retain(|f| {
                f.id != "doc.csp" && f.id != "doc.framing" && !f.id.starts_with("cookie.")
            });
            observed
        };
        findings.push(finding(
            "header.projection-redacted", Severity::Info, "Response evidence intentionally incomplete",
            "CSP, frame-ancestors and cookie attributes were not collected; these controls are unassessed.",
        ));
        if projection.limited || projection.edited {
            findings.push(finding(
                "header.projection-limited", Severity::Info, "Filtered response evidence is incomplete or edited",
                "Allowed header fields may be missing, altered or limited. Header controls are not assessed from this artifact.",
            ));
        }
        findings.sort_by_key(|f| f.id);
        Ok(findings)
    } else {
        analyze_full(input)
    }
}

/// Review a full block. Both CRLF and LF are accepted; a final blank line
/// is required, including for explicitly supplied status-less blocks.
fn analyze_full(input: &str) -> Result<Vec<Finding>, &'static str> {
    use Severity::*;
    let (status, fields) = parse(input)?;
    let mut out = Vec::new();
    let mut hsts = field(&fields, "strict-transport-security");
    match hsts.next() {
        None => out.push(finding("hsts.absent", Info, "No HSTS header in capture", "Review if this was served over HTTPS. This offline capture does not establish transport or inherited HSTS.")),
        Some(first) => {
            if !active_hsts(first) { out.push(finding("hsts.age", Low, "No positive HSTS max-age in first field", "Check the first Strict-Transport-Security field for a single positive max-age on HTTPS.")); }
            if hsts.next().is_some() { out.push(finding("hsts.multiple", Low, "Multiple HSTS fields", "Publish one unambiguous Strict-Transport-Security field.")); }
        }
    }
    let mut sniff = field(&fields, "x-content-type-options");
    if !sniff
        .next()
        .is_some_and(|v| v.eq_ignore_ascii_case("nosniff"))
        || sniff.next().is_some()
    {
        out.push(finding(
            "mime.nosniff",
            Low,
            "Missing or ambiguous nosniff setting",
            "Set one X-Content-Type-Options field to nosniff alongside the correct Content-Type.",
        ));
    }
    let mut types = field(&fields, "content-type");
    let mime = types
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    let has_body = !matches!(status, 204 | 205 | 304);
    if has_body && (!valid_media_type(mime) || types.next().is_some()) {
        out.push(finding(
            "doc.type-unknown",
            Info,
            "Document-specific checks skipped",
            "Cannot establish a single media type from the captured headers.",
        ));
    } else if has_body
        && (mime.eq_ignore_ascii_case("text/html")
            || mime.eq_ignore_ascii_case("application/xhtml+xml"))
    {
        let csp: Vec<_> = field(&fields, "content-security-policy")
            .filter(|p| !p.is_empty())
            .collect();
        if csp.is_empty() {
            let ro = field(&fields, "content-security-policy-report-only")
                .next()
                .is_some();
            out.push(finding("doc.csp", Low, "No enforcing CSP header observed", if ro {
                "A report-only field was present. It does not enforce a policy."
            } else { "Review an enforcing Content-Security-Policy for this HTML response. HTML meta policies were not inspected." }));
        }
        // Each comma-delimited enforced policy intersects with the others.
        // Within a policy the first occurrence of a directive is the one used.
        let mut ancestor_seen = false;
        let mut explicit_nonstar = false;
        for policy in csp.iter().flat_map(|p| p.split(',')) {
            for directive in policy.split(';') {
                let mut words = directive.split_ascii_whitespace();
                if words
                    .next()
                    .is_some_and(|k| k.eq_ignore_ascii_case("frame-ancestors"))
                {
                    ancestor_seen = true;
                    if !words.any(|s| s == "*") {
                        explicit_nonstar = true;
                    }
                    break;
                }
            }
        }
        let mut xfo = field(&fields, "x-frame-options");
        let xfo_ok = xfo.next().is_some_and(|v| {
            v.eq_ignore_ascii_case("deny") || v.eq_ignore_ascii_case("sameorigin")
        }) && xfo.next().is_none();
        if (ancestor_seen && !explicit_nonstar) || (!ancestor_seen && !xfo_ok) {
            out.push(finding("doc.framing", Low, "Review HTML embedding policy", "No non-wildcard frame-ancestors directive or applicable unambiguous DENY/SAMEORIGIN fallback was observed. Confirm whether embedding is intentional."));
        }
        let known = [
            "no-referrer",
            "no-referrer-when-downgrade",
            "origin",
            "origin-when-cross-origin",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
            "unsafe-url",
        ];
        let last = field(&fields, "referrer-policy")
            .flat_map(|s| s.split(','))
            .map(str::trim)
            .filter_map(|s| known.iter().copied().find(|k| k.eq_ignore_ascii_case(s)))
            .last();
        match last {
            Some("unsafe-url" | "no-referrer-when-downgrade") => out.push(finding(
                "doc.referrer-wide",
                Low,
                "Referrer policy can disclose the full URL cross-origin",
                "Consider a stricter policy if paths or queries can contain sensitive data.",
            )),
            None => out.push(finding(
                "doc.referrer-default",
                Info,
                "No recognized referrer policy in headers",
                "Browser defaults, document metadata and per-element policies are not inferred.",
            )),
            _ => {}
        }
    }
    let mut cookies = Cookies::default();
    for cookie in field(&fields, "set-cookie") {
        cookies.observe(cookie);
    }
    cookies.finish(&mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ids(s: &str) -> Vec<&'static str> {
        analyze(s).unwrap().into_iter().map(|f| f.id).collect()
    }

    #[test]
    fn hardened_html() {
        assert!(ids("HTTP/2 200\r\nContent-Type: text/html; charset=utf-8\r\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\nStrict-Transport-Security: max-age=\"86400\"\r\nX-Content-Type-Options: NOSNIFF\r\nReferrer-Policy: no-referrer\r\nSet-Cookie: x=opaque; Secure; HttpOnly; SameSite=Lax\r\n\r\n").is_empty());
    }
    #[test]
    fn default_vs_report_only_not_confused() {
        let r = analyze("Content-Type: text/html\nContent-Security-Policy-Report-Only: frame-ancestors 'none'\n\n").unwrap();
        assert!(
            r.iter()
                .any(|f| f.id == "doc.csp" && f.detail.contains("report-only"))
        );
        assert!(r.iter().any(|f| f.id == "doc.framing"));
        assert!(
            !ids("Content-Type: application/json\n\n")
                .iter()
                .any(|k| k.starts_with("doc."))
        );
        assert!(
            !ids("HTTP/1.1 304 Not Modified\nContent-Type: text/html\n\n").contains(&"doc.csp")
        );
    }
    #[test]
    fn html_redirect_can_contain_an_html_body() {
        let observed = ids("HTTP/1.1 302 Found\nContent-Type: text/html\n\n");
        assert!(observed.contains(&"doc.csp"));
        assert!(observed.contains(&"doc.framing"));
        assert!(
            !ids("HTTP/1.1 304 Not Modified\nContent-Type: text/html\n\n").contains(&"doc.csp")
        );
    }

    #[test]
    fn cookie_counts_no_identifiers_or_values() {
        let r = analyze("Set-Cookie: PRIVATE_NAME=SECRET; SameSite=None\nSet-Cookie: z=SecureHttpOnly; NotSecure; SameSite=Lax\nSet-Cookie: a=b; Secure; hTtPoNlY; SameSite=Lax; SameSite=None\nSet-Cookie: broken\nPrivate: SECRET\n\n").unwrap();
        for f in &r {
            for text in [f.id, f.title, &f.detail] {
                assert!(!text.contains("SECRET") && !text.contains("PRIVATE_NAME"));
            }
        }
        for (k, n) in [
            ("cookie.secure", "2 "),
            ("cookie.httponly", "2 "),
            ("cookie.none-insecure", "1 "),
            ("cookie.unparsed", "1 "),
        ] {
            assert!(r.iter().any(|f| f.id == k && f.detail.starts_with(n)));
        }
    }
    #[test]
    fn cookie_prefix_review_checks_only_declared_attributes() {
        let report = analyze(concat!(
            "Set-Cookie: __Host-PRIVATE=SECRET; Secure; Path=/\n",
            "Set-Cookie: __host-PRIVATE=SECRET; Secure; Path=/; Domain=PRIVATE\n",
            "Set-Cookie: __HOST-PRIVATE=SECRET; Secure; Path=/; Path=/\n",
            "Set-Cookie: __Host-PRIVATE=SECRET; Secure\n",
            "Set-Cookie: __Secure-PRIVATE=SECRET; HttpOnly\n",
            "Set-Cookie: __secure-PRIVATE=SECRET; Secure\n",
            "Set-Cookie: normal__Host-PRIVATE=SECRET; HttpOnly\n\n",
        ))
        .unwrap();
        for (id, count) in [("cookie.host-prefix", "3 "), ("cookie.secure-prefix", "1 ")] {
            assert!(
                report
                    .iter()
                    .any(|f| f.id == id && f.detail.starts_with(count))
            );
        }
        for finding in report {
            assert!(!finding.detail.contains("PRIVATE") && !finding.detail.contains("SECRET"));
        }
    }

    #[test]
    fn actual_field_matching_and_framing_precedence() {
        assert!(ids("content-type: text/html\nX-Frame-Options: DENY\nCONTENT-security-POLICY: frame-ancestors *; frame-ancestors 'none'\n\n").contains(&"doc.framing"));
        assert!(!ids("Content-Type: text/html\nContent-Security-Policy: frame-ancestors *, frame-ancestors 'self'\n\n").contains(&"doc.framing"));
        assert!(
            !ids("content-type: text/html\nx-frame-options: sameorigin\n\n")
                .contains(&"doc.framing")
        );
        assert!(
            ids("Content-Type: text/html\nX-Frame-Options: deny\nX-Frame-Options: sameorigin\n\n")
                .contains(&"doc.framing")
        );
    }
    #[test]
    fn hsts_and_referrer_order() {
        let x = ids(
            "strict-transport-security: max-age=0\nstrict-transport-security: max-age=42\ncontent-type: text/html\nreferrer-policy: unsafe-url, no-referrer, future-policy\n\n",
        );
        assert!(x.contains(&"hsts.multiple") && x.contains(&"hsts.age"));
        assert!(!x.contains(&"doc.referrer-wide"));
        assert!(!active_hsts("max-age=2; max-age=8"));
        assert!(!active_hsts("max-age=+10"));
        assert!(active_hsts("max-age=999999999999999999999999999999999"));
    }
    #[test]
    fn malformed_and_truncated_sections_fail_closed() {
        for s in [
            "",
            "\n",
            "Nope\n\n",
            "Bad Name: SECRET\n\n",
            "Fold: a\n continuation\n\n",
            "X: a\rZ\n\n",
            "X: a\u{7f}\n\n",
            "X: a\n",
            "X: a\n\nbody",
            "HTTP/1.1 200 Ok\n\nHTTP/1.1 200 Ok\n\n",
            "HTTP/9 200\n\n",
            "HTTP/1.1 101\n\n",
        ] {
            assert!(analyze(s).is_err());
        }
    }
    #[test]
    fn size_limits_and_boundaries() {
        assert!(analyze(&format!("X:{}\n\n", "a".repeat(MAX_LINE - 2))).is_ok());
        assert!(analyze(&format!("X:{}\n\n", "a".repeat(MAX_LINE - 1))).is_err());
        assert!(analyze(&("X:a\n".repeat(MAX_FIELDS) + "\n")).is_ok());
        assert!(analyze(&("X:a\n".repeat(MAX_FIELDS + 1) + "\n")).is_err());
        assert!(analyze(&"x".repeat(MAX_SECTION + 1)).is_err());
    }
}
