//! Offline inspection and revision comparison of explicitly supplied local text.
//!
//! This is an editor-side review of HTTP-like examples, not an HTTP parser for
//! network traffic. It never sends, decodes, resolves, or executes a message.
//! The inspection result retains only counts, a final response status, and
//! static diagnostic observations. Diff rows intentionally retain user-authored
//! text; callers must treat the diff as ephemeral and not log or persist it.

use crate::{Finding, headers, scope};
use serde::Serialize;
use std::collections::BTreeMap;

pub const MAX_LAB_BYTES: usize = 64 * 1024;
pub const MAX_LAB_LINES: usize = 1024;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LabReport {
    pub request_headers: usize,
    pub request_body_bytes: usize,
    pub response_status: u16,
    pub response_headers: usize,
    pub response_body_bytes: usize,
    pub observations: Vec<Finding>,
    pub warnings: Vec<&'static str>,
}

fn validate_text(input: &str) -> Result<(), &'static str> {
    scope::validate_artifact(input.as_bytes(), MAX_LAB_BYTES)?;
    if input.split_inclusive('\n').take(MAX_LAB_LINES + 1).count() > MAX_LAB_LINES {
        return Err("lab text exceeds the line limit");
    }
    Ok(())
}

fn token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn version(value: &str) -> bool {
    matches!(value, "HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/3")
}

fn request_start(line: &str) -> Result<(), &'static str> {
    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let protocol = parts.next().unwrap_or("");
    if method.is_empty()
        || !method.bytes().all(token)
        || target.is_empty()
        || target.chars().any(|c| c.is_whitespace() || c.is_control())
        || !version(protocol)
        || parts.next().is_some()
    {
        return Err("invalid HTTP-like request start line");
    }
    Ok(())
}

fn response_start(line: &str) -> Result<u16, &'static str> {
    let mut parts = line.splitn(3, ' ');
    if !parts.next().is_some_and(version) {
        return Err("invalid HTTP-like response start line");
    }
    // The existing response header analyzer requires a single final response.
    parts
        .next()
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .filter(|n| (200..=599).contains(n))
        .ok_or("response must have a final status code")
}

fn take_line(raw: &str) -> Result<(&str, &str), &'static str> {
    let (line, tail) = raw
        .split_once('\n')
        .ok_or("missing blank line at end of header block")?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.len() > MAX_HEADER_LINE_BYTES
        || line.bytes().any(|b| b.is_ascii_control() && b != b'\t')
    {
        return Err("invalid or oversized HTTP-like header line");
    }
    Ok((line, tail))
}

#[derive(Default)]
struct Framing {
    lengths: usize,
    invalid_length: bool,
    declared_length: Option<u64>,
    transfer_encoding: bool,
}

impl Framing {
    fn observe(&mut self, name: &str, value: &str) {
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            self.lengths += 1;
            // Deliberately do not select a value from a comma-separated list
            // or conflicting fields. Only a single decimal integer is used
            // for the offline count comparison.
            let parsed = (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
                .then(|| value.parse::<u64>().ok())
                .flatten();
            if parsed.is_none() {
                self.invalid_length = true;
            }
            if self.lengths == 1 {
                self.declared_length = parsed;
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            self.transfer_encoding = true;
        }
    }

    fn warnings(&self, body_bytes: usize, request: bool, out: &mut Vec<&'static str>) {
        if self.lengths > 1 {
            out.push(if request {
                "Request: repeated Content-Length fields; no length selected."
            } else {
                "Response: repeated Content-Length fields; no length selected."
            });
        }
        if self.invalid_length {
            out.push(if request {
                "Request: invalid or out-of-range Content-Length."
            } else {
                "Response: invalid or out-of-range Content-Length."
            });
        }
        if self.transfer_encoding {
            out.push(if request {
                "Request: Transfer-Encoding is present; body counted as supplied, not decoded."
            } else {
                "Response: Transfer-Encoding is present; body counted as supplied, not decoded."
            });
        }
        // A declared length is not directly comparable with an undecoded
        // transfer-encoded body. Repeated and invalid lengths are ambiguous.
        if self.lengths == 1
            && !self.transfer_encoding
            && self.declared_length.is_some_and(|n| n != body_bytes as u64)
        {
            out.push(if request {
                "Request: declared Content-Length differs from supplied body bytes."
            } else {
                "Response: declared Content-Length differs from supplied body bytes."
            });
        }
    }
}

struct Message<'a> {
    start: &'a str,
    header_block: &'a str,
    headers: usize,
    body_bytes: usize,
    framing: Framing,
}

fn message(input: &str) -> Result<Message<'_>, &'static str> {
    validate_text(input)?;
    let (start, mut remaining) = take_line(input)?;
    let mut headers = 0;
    let mut framing = Framing::default();
    loop {
        let (line, tail) = take_line(remaining)?;
        remaining = tail;
        if line.is_empty() {
            return Ok(Message {
                start,
                header_block: &input[..input.len() - tail.len()],
                headers,
                body_bytes: tail.len(),
                framing,
            });
        }
        let (name, value) = line
            .split_once(':')
            .ok_or("malformed HTTP-like header field")?;
        if name.is_empty() || !name.bytes().all(token) {
            return Err("invalid or folded HTTP-like header name");
        }
        headers += 1;
        framing.observe(name, value);
    }
}

/// Inspect one request and one final response, with LF or CRLF line endings
/// and an explicit blank line terminating each header section. Body lengths
/// are UTF-8 bytes after that separator, including any body line endings.
/// Only the response header block reaches the existing security analyzer
/// (which imposes its own header-field limit). Warnings are observations of
/// supplied text, not protocol-validity or vulnerability verdicts.
pub fn inspect(request: &str, response: &str) -> Result<LabReport, &'static str> {
    let request = message(request)?;
    request_start(request.start)?;
    let response = message(response)?;
    let response_status = response_start(response.start)?;
    let observations = headers::analyze(response.header_block)?;
    let mut warnings = Vec::new();
    request
        .framing
        .warnings(request.body_bytes, true, &mut warnings);
    response
        .framing
        .warnings(response.body_bytes, false, &mut warnings);
    Ok(LabReport {
        request_headers: request.headers,
        request_body_bytes: request.body_bytes,
        response_status,
        response_headers: response.headers,
        response_body_bytes: response.body_bytes,
        observations,
        warnings,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DiffKind {
    Equal,
    Removed,
    Added,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffRow {
    pub kind: DiffKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    /// Exact line text, including LF/CRLF when present. The last line may
    /// have no terminator. This contains the user's supplied editor text.
    pub text: String,
}

fn row(kind: DiffKind, old: Option<usize>, new: Option<usize>, text: &str) -> DiffRow {
    DiffRow {
        kind,
        old_line: old.map(|i| i + 1),
        new_line: new.map(|i| i + 1),
        text: text.to_owned(),
    }
}

/// Exact, minimal line insert/delete diff, with one-based line numbers.
/// A longest-common-subsequence merge gives deterministic removal-before-add
/// tie-breaking; common prefix/suffix trim keeps nearby edits inexpensive.
/// At 1024 lines the worst-case DP matrix is 2.01 MiB (u16 cells).
pub fn diff(before: &str, after: &str) -> Result<Vec<DiffRow>, &'static str> {
    validate_text(before)?;
    validate_text(after)?;
    let before: Vec<_> = before.split_inclusive('\n').collect();
    let after: Vec<_> = after.split_inclusive('\n').collect();
    let prefix = before
        .iter()
        .zip(&after)
        .take_while(|(a, b)| a == b)
        .count();
    let suffix = before[prefix..]
        .iter()
        .rev()
        .zip(after[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let before_end = before.len() - suffix;
    let after_end = after.len() - suffix;
    let left = &before[prefix..before_end];
    let right = &after[prefix..after_end];

    // Intern middle lines without retaining another copy of their text. The
    // DP compares small integers, not repeated long header/body strings.
    let mut ids = BTreeMap::new();
    let mut next = 0u16;
    let symbols: Vec<_> = left
        .iter()
        .chain(right)
        .map(|&line| {
            *ids.entry(line).or_insert_with(|| {
                next += 1;
                next
            })
        })
        .collect();
    let (l, r) = symbols.split_at(left.len());

    let width = r.len() + 1;
    let mut dp = vec![0u16; (l.len() + 1) * width];
    for i in (0..l.len()).rev() {
        for j in (0..r.len()).rev() {
            let at = i * width + j;
            dp[at] = if l[i] == r[j] {
                dp[at + width + 1] + 1
            } else {
                dp[at + width].max(dp[at + 1])
            };
        }
    }

    let mut out = Vec::with_capacity(before.len() + after.len());
    for (i, &text) in before[..prefix].iter().enumerate() {
        out.push(row(DiffKind::Equal, Some(i), Some(i), text));
    }
    let (mut i, mut j) = (0, 0);
    while i < l.len() || j < r.len() {
        if i < l.len() && j < r.len() && l[i] == r[j] {
            out.push(row(
                DiffKind::Equal,
                Some(prefix + i),
                Some(prefix + j),
                left[i],
            ));
            i += 1;
            j += 1;
        } else if i < l.len() && (j == r.len() || dp[(i + 1) * width + j] >= dp[i * width + j + 1])
        {
            out.push(row(DiffKind::Removed, Some(prefix + i), None, left[i]));
            i += 1;
        } else {
            out.push(row(DiffKind::Added, None, Some(prefix + j), right[j]));
            j += 1;
        }
    }
    for i in 0..suffix {
        out.push(row(
            DiffKind::Equal,
            Some(before_end + i),
            Some(after_end + i),
            before[before_end + i],
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: &str = "GET / HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n";
    const RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";

    #[test]
    fn inspection_counts_utf8_bytes_and_reuses_response_observations_only() {
        let request =
            "POST /authored HTTP/1.1\r\nContent-Length: 4\r\nHost: fixture.invalid\r\n\r\né\r\n";
        let response = "HTTP/1.1 204 No Content\nContent-Length: 0\n\n";
        let result = inspect(request, response).unwrap();
        assert_eq!((result.request_headers, result.request_body_bytes), (2, 4));
        assert_eq!(result.response_status, 204);
        assert_eq!(
            (result.response_headers, result.response_body_bytes),
            (1, 0)
        );
        assert!(result.warnings.is_empty());
        assert_eq!(result.observations, headers::analyze(response).unwrap());
    }

    #[test]
    fn header_case_insensitive_warnings_and_bodies_never_parsed_as_headers() {
        let request = "POST /authored HTTP/1.1\nCoNtEnT-LeNgTh: 1\n\né";
        let response = "HTTP/1.1 200 OK\ncontent-type: text/plain\nCONTENT-LENGTH: 22\n\nContent-Length: 999\nX";
        let result = inspect(request, response).unwrap();
        assert_eq!(result.request_body_bytes, 2);
        assert_eq!(result.response_headers, 2);
        assert_eq!(result.response_body_bytes, 21);
        assert_eq!(
            result.warnings,
            [
                "Request: declared Content-Length differs from supplied body bytes.",
                "Response: declared Content-Length differs from supplied body bytes.",
            ]
        );
        let request = "GET / HTTP/1.1\ncontent-length: 4\nCONTENT-LENGTH: invalid\n\nhi";
        let response =
            "HTTP/1.1 200 OK\nTransfer-Encoding: illustrative\nContent-Length: 99\n\nopaque";
        let result = inspect(request, response).unwrap();
        assert_eq!(
            result.warnings,
            [
                "Request: repeated Content-Length fields; no length selected.",
                "Request: invalid or out-of-range Content-Length.",
                "Response: Transfer-Encoding is present; body counted as supplied, not decoded.",
            ]
        );
        for invalid in ["", "-1", "+1", "2, 2", "184467440737095516160"] {
            let text = format!("GET / HTTP/1.1\nContent-Length: {invalid}\n\n");
            let result = inspect(&text, RESPONSE).unwrap();
            assert_eq!(
                result.warnings,
                ["Request: invalid or out-of-range Content-Length."]
            );
        }
    }

    #[test]
    fn inspection_summary_and_errors_do_not_echo_secret_shaped_synthetic_text() {
        let request = "PRIVATE-METHOD /PRIVATE-TARGET HTTP/1.1\nX-PRIVATE-NAME: PRIVATE-VALUE\n\nPRIVATE-BODY";
        let response = "HTTP/1.1 200 PRIVATE-REASON\nSet-Cookie: PRIVATE-COOKIE=PRIVATE-VALUE\nContent-Type: text/plain\n\nPRIVATE-BODY";
        let result = inspect(request, response).unwrap();
        assert!(!format!("{result:?}").contains("PRIVATE"));
        assert!(!serde_json::to_string(&result).unwrap().contains("PRIVATE"));
        for invalid in [
            "PRIVATE-TARGET\n\n",
            "GET / HTTP/1.1\nPRIVATE-FIELD\n\n",
            "GET / HTTP/1.1\n PRIVATE-FOLDED: 1\n\n",
        ] {
            assert!(!inspect(invalid, RESPONSE).unwrap_err().contains("PRIVATE"));
        }
    }

    #[test]
    fn malformed_incomplete_and_oversize_inputs_are_rejected() {
        for invalid in [
            "",
            "GET / HTTP/1.1\n",
            "HTTP/1.1 200 OK\n\n",
            "GET / HTTP/9\n\n",
            "GET  / HTTP/1.1\n\n",
            "GET /with space HTTP/1.1\n\n",
            "GET / HTTP/1.1\nBad Name: value\n\n",
            "GET / HTTP/1.1\nHeader: value\rmore\n\n",
            "GET / HTTP/1.1\n\n\0",
        ] {
            assert!(inspect(invalid, RESPONSE).is_err(), "{invalid:?}");
        }
        for invalid in [
            "GET / HTTP/1.1\n\n",
            "HTTP/1.1 100 Continue\n\n",
            "HTTP/1.1 600 Invalid\n\n",
            "HTTP/1.1 20 Invalid\n\n",
            "HTTP/1.1 200 OK\n",
        ] {
            assert!(inspect(REQUEST, invalid).is_err(), "{invalid:?}");
        }
        let start = "GET / HTTP/1.1\n\n";
        let exact = format!("{start}{}", "x".repeat(MAX_LAB_BYTES - start.len()));
        assert!(inspect(&exact, RESPONSE).is_ok());
        assert!(inspect(&(exact + "x"), RESPONSE).is_err());
        let line = format!(
            "GET / HTTP/1.1\nX: {}\n\n",
            "x".repeat(MAX_HEADER_LINE_BYTES)
        );
        assert!(inspect(&line, RESPONSE).is_err());
        let exact_lines = format!("{start}{}", "\n".repeat(MAX_LAB_LINES - 2));
        assert!(inspect(&exact_lines, RESPONSE).is_ok());
        assert!(inspect(&(exact_lines + "\n"), RESPONSE).is_err());
    }

    fn verify_reconstruction(before: &str, after: &str, rows: &[DiffRow]) {
        let mut old = String::new();
        let mut new = String::new();
        let (mut old_line, mut new_line) = (0, 0);
        for row in rows {
            if row.kind != DiffKind::Added {
                old.push_str(&row.text);
                old_line += 1;
                assert_eq!(row.old_line, Some(old_line));
            } else {
                assert_eq!(row.old_line, None);
            }
            if row.kind != DiffKind::Removed {
                new.push_str(&row.text);
                new_line += 1;
                assert_eq!(row.new_line, Some(new_line));
            } else {
                assert_eq!(row.new_line, None);
            }
        }
        assert_eq!(old, before);
        assert_eq!(new, after);
    }

    #[test]
    fn diff_is_exact_and_deterministic_including_line_endings() {
        let before = "same\r\nold\nrepeat\nrepeat\nlast";
        let after = "same\r\nnew\nrepeat\nlast\n";
        let rows = diff(before, after).unwrap();
        assert_eq!(rows, diff(before, after).unwrap());
        verify_reconstruction(before, after, &rows);
        assert_eq!(rows.iter().filter(|r| r.kind == DiffKind::Equal).count(), 2);
        assert_eq!(diff("a\r\n", "a\n").unwrap().len(), 2);
        assert_eq!(diff("", "").unwrap(), []);
        verify_reconstruction("", "\n", &diff("", "\n").unwrap());
        verify_reconstruction("é", "", &diff("é", "").unwrap());
        let tie = diff("a\nb\n", "b\na\n").unwrap();
        assert_eq!(tie[0].kind, DiffKind::Removed);
        assert_eq!(tie[0].text, "a\n");
    }

    #[test]
    fn diff_bounds_and_maximal_middle_are_exercised() {
        let exact = "a".repeat(MAX_LAB_BYTES);
        assert_eq!(diff(&exact, &exact).unwrap().len(), 1);
        assert!(diff(&(exact + "a"), "").is_err());
        assert!(diff("", &"a\n".repeat(MAX_LAB_LINES + 1)).is_err());
        let before = "a\n".repeat(MAX_LAB_LINES);
        let after = "b\n".repeat(MAX_LAB_LINES);
        let rows = diff(&before, &after).unwrap();
        assert_eq!(rows.len(), 2 * MAX_LAB_LINES);
        assert_eq!(rows.iter().filter(|r| r.kind == DiffKind::Equal).count(), 0);
        verify_reconstruction(&before, &after, &rows);
    }

    #[test]
    fn short_diffs_match_brute_force_lcs_lengths() {
        fn make(n: usize, bits: usize) -> String {
            (0..n)
                .map(|i| if bits & (1 << i) == 0 { "a\n" } else { "b\n" })
                .collect()
        }
        fn brute(a: &[&str], b: &[&str]) -> usize {
            (0..(1 << a.len()))
                .filter_map(|mask| {
                    let mut remaining = b.iter();
                    let mut matched = 0;
                    for (i, value) in a.iter().enumerate() {
                        if mask & (1 << i) != 0 {
                            remaining.find(|v| *v == value)?;
                            matched += 1;
                        }
                    }
                    Some(matched)
                })
                .max()
                .unwrap()
        }
        for n in 0..=4 {
            for m in 0..=4 {
                for a in 0..(1 << n) {
                    for b in 0..(1 << m) {
                        let before = make(n, a);
                        let after = make(m, b);
                        let rows = diff(&before, &after).unwrap();
                        verify_reconstruction(&before, &after, &rows);
                        let expected = brute(
                            &before.split_inclusive('\n').collect::<Vec<_>>(),
                            &after.split_inclusive('\n').collect::<Vec<_>>(),
                        );
                        assert_eq!(
                            rows.iter().filter(|r| r.kind == DiffKind::Equal).count(),
                            expected
                        );
                    }
                }
            }
        }
    }
}
