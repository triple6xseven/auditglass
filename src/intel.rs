//! Local inventory of operator-supplied indicators. Each nonblank input line
//! must contain exactly one value. Nothing is looked up, resolved, probed or
//! inferred to be malicious. This deliberately is not an extractor for logs.

use std::{collections::BTreeSet, net::IpAddr};

/// Return sorted, unique `ip:`, `domain:`, or `sha256:` records.
///
/// Surrounding ASCII spaces/tabs and CRLF line endings are permitted. DNS
/// names must use ASCII LDH labels, contain at least two labels, and have an
/// alphabetic suffix of 2+ bytes; a single final root dot is optional. This
/// conservative subset does not check registration, the PSL, or international
/// TLDs. A 64-digit ASCII hex value is classified *syntactically* as SHA-256;
/// never pass passwords, API keys, or whole logs into the indicator importer.
pub fn normalize(input: &str) -> Vec<String> {
    input
        .lines()
        .filter_map(normalize_one)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// One manually supplied indicator, without building a temporary set or vector.
/// Snapshot validation calls this directly and separately enforces byte-exact canonical text.
pub(crate) fn normalize_one(line: &str) -> Option<String> {
    let value = line.trim_matches([' ', '\t']);
    if value.is_empty() || value.len() > 254 || !value.is_ascii() {
        return None;
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        Some(format!("ip:{ip}"))
    } else if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("sha256:{}", value.to_ascii_lowercase()))
    } else {
        dns_name(value).map(|name| format!("domain:{}", name.to_ascii_lowercase()))
    }
}

fn dns_name(value: &str) -> Option<&str> {
    let name = value.strip_suffix('.').unwrap_or(value);
    if name.len() > 253 {
        return None;
    }
    let (_, tld) = name.rsplit_once('.')?;
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    name.split('.')
        .all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_and_deduplicates_whole_lines_only() {
        let input = " \tEXAMPLE.Test. \r\nexample.test\n2001:0DB8:0:0::1\n2001:db8::1\n192.0.2.1\n192.0.2.1";
        assert_eq!(
            normalize(input),
            ["domain:example.test", "ip:192.0.2.1", "ip:2001:db8::1"]
        );
        assert!(normalize("").is_empty());
    }

    #[test]
    fn hash_shape_is_exact_and_case_insensitive() {
        let digest = "Ab12".repeat(16);
        assert_eq!(
            normalize(&format!("{digest}\n{}", digest.to_lowercase())),
            [format!("sha256:{}", digest.to_ascii_lowercase())]
        );
        for invalid in ["a".repeat(63), "g".repeat(64), "0".repeat(65)] {
            assert!(normalize(&invalid).is_empty());
        }
    }

    #[test]
    fn does_not_extract_from_mixed_text_or_report_secret_bearing_fields() {
        let input = [
            "https://EXAMPLE.test/a?token=redacted",
            "user:secret@example.test",
            "alice@example.test",
            "Host: example.test",
            "example.test Note",
            "example.test:443",
            "example.test#fragment",
            "Authorization: literal",
            "cookie=example.test",
            "*.example.test",
            "//example.test",
            "[2001:db8::1]",
            "fe80::1%eth0",
            "127.1",
            "256.0.0.1",
            "192.168.001.001",
            "example..test",
            ".example.test",
            "example.test..",
            "bad-.test",
            "-bad.test",
            "bad.test\u{0000}",
            "example.test\rjunk",
            "münchen.test",
            "localhost",
            "_svc.test",
        ]
        .join("\n");
        assert!(normalize(&input).is_empty());
    }

    #[test]
    fn enforces_label_and_name_limits_without_overflow() {
        let a = "a".repeat(63);
        let max = format!("{a}.{a}.{a}.{}", "z".repeat(61));
        assert_eq!(max.len(), 253);
        assert_eq!(normalize(&format!("{max}.")), [format!("domain:{max}")]);
        assert!(normalize(&format!("{max}z")).is_empty());
        assert!(normalize(&format!("{}.test", "a".repeat(64))).is_empty());
        assert!(normalize(&"a".repeat(100_000)).is_empty());
    }
}
