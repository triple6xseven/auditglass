//! Byte-level integrity of a validated local report. This does not sign a
//! report, establish its provenance, or prove that its observations are true.

use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Receipt {
    pub schema: u32,
    pub algorithm: &'static str,
    pub sha256: String,
    pub bytes: usize,
    pub case_id: String,
}

/// Validate the report structure before hashing. A leading UTF-8 BOM is
/// tolerated for interoperability, but is included in the hash and byte count.
pub fn create(input: &str) -> Result<Receipt, &'static str> {
    if input.len() > crate::snapshot::MAX_REPORT_BYTES {
        return Err("report exceeds the byte limit");
    }
    let report_text = input.strip_prefix('\u{feff}').unwrap_or(input);
    if report_text.starts_with('\u{feff}') {
        return Err("integrity receipt accepts at most one leading UTF-8 BOM");
    }
    let report = crate::snapshot::parse(report_text)
        .map_err(|_| "integrity receipt requires a valid sanitized AuditGlass report")?;

    Ok(Receipt {
        schema: 1,
        algorithm: "sha256",
        sha256: format!("{:x}", Sha256::digest(input.as_bytes())),
        bytes: input.len(),
        case_id: report.case_id.to_owned(),
    })
}

/// Match a 64-digit ASCII hexadecimal SHA-256 digest. Accept either case, not
/// leading/trailing whitespace or a checksum-file prefix. A mismatched digest
/// is distinct from an invalid digest or an invalid report.
pub fn verify(input: &str, expected: &str) -> Result<bool, &'static str> {
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected exactly 64 hexadecimal SHA-256 digits");
    }

    let receipt = create(input)?;
    Ok(receipt.sha256.eq_ignore_ascii_case(expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = r#"{"schema":1,"case_id":"demo-1","findings":[],"indicators":[]}"#;
    const DIGEST: &str = "852ec0c0328c3db4a2110ca6f59086a9f30843fc555559227249bb84711f3b6e";

    #[test]
    fn receipt_matches_independent_sha256_and_contains_only_metadata() {
        let actual = create(REPORT).unwrap();
        assert_eq!(
            actual,
            Receipt {
                schema: 1,
                algorithm: "sha256",
                sha256: DIGEST.into(),
                bytes: REPORT.len(),
                case_id: "demo-1".into(),
            }
        );
        assert_eq!(verify(REPORT, DIGEST), Ok(true));
        assert_eq!(verify(REPORT, &DIGEST.to_ascii_uppercase()), Ok(true));
        let value = serde_json::to_value(actual).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 5);
        assert!(value.get("findings").is_none());
    }

    #[test]
    fn receipt_covers_original_bytes_not_canonical_json() {
        // These byte streams parse to the same report. Their receipts
        // deliberately differ after whitespace, ordering, or BOM changes.
        let reordered = r#"{"findings":[],"indicators":[],"case_id":"demo-1","schema":1}"#;
        let with_newline = format!("{REPORT}\n");
        let with_bom = format!("\u{feff}{REPORT}");
        for variant in [reordered, with_newline.as_str(), with_bom.as_str()] {
            let receipt = create(variant).unwrap();
            assert_ne!(receipt.sha256, DIGEST);
            assert_eq!(receipt.bytes, variant.len());
            assert_eq!(receipt.case_id, "demo-1");
            assert_eq!(verify(variant, DIGEST), Ok(false));
            assert_eq!(verify(variant, &receipt.sha256), Ok(true));
        }
        assert_eq!(with_bom.len(), REPORT.len() + 3);
    }

    #[test]
    fn rejects_invalid_reports_and_does_not_echo_diagnostics() {
        let secret = "sample_sensitive_marker";
        for malformed in [
            format!("Set-Cookie: x={secret}"),
            REPORT.replace("\"schema\":1", "\"schema\":42"),
            REPORT.replace("\"case_id\":\"demo-1\"", "\"case_id\":\"../invalid\""),
            REPORT.replace('{', &format!("{{\"unknown\":\"{secret}\",")),
            format!("\u{feff}\u{feff}{REPORT}"),
        ] {
            let error = create(&malformed).unwrap_err();
            assert!(!error.contains(secret));
            assert!(verify(&malformed, DIGEST).is_err());
        }
    }

    #[test]
    fn expected_digest_is_strict_without_exposing_invalid_input() {
        for bad in [
            "".to_owned(),
            DIGEST[..63].to_owned(),
            format!(" {DIGEST}"),
            format!("{DIGEST}\n"),
            format!("sha256:{DIGEST}"),
            "g".repeat(64),
            "é".repeat(32),
            "sensitive_value".to_owned(),
        ] {
            assert_eq!(
                verify(REPORT, &bad),
                Err("expected exactly 64 hexadecimal SHA-256 digits")
            );
        }
        assert_eq!(verify(REPORT, &"0".repeat(64)), Ok(false));
    }

    #[test]
    fn byte_limit_includes_bom() {
        let limit = crate::snapshot::MAX_REPORT_BYTES;
        let bounded = format!("\u{feff}{REPORT}{}", " ".repeat(limit - REPORT.len() - 3));
        assert_eq!(create(&bounded).unwrap().bytes, limit);
        assert!(create(&(bounded + " ")).is_err());
    }
}
