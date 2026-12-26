//! Admission rules for local, user-supplied evidence. Validation is pure:
//! it does not open files, resolve names, contact hosts, or copy evidence.

/// Default per-artifact ceiling. A reader must also bound its *read*, not
/// merely validate a buffer after reading an unbounded file or stream.
pub const MAX_ARTIFACT_BYTES: usize = 2 * 1024 * 1024;

/// A case ID is an opaque label, not a path or proof of authorization.
pub fn validate_case_id(id: &str) -> Result<(), &'static str> {
    let bytes = id.as_bytes();
    if !(1..=64).contains(&bytes.len()) {
        return Err("case ID must be 1 to 64 ASCII characters");
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err("case ID must start with an ASCII letter or digit");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_'))
    {
        return Err("case ID may contain only ASCII letters, digits, hyphens, and underscores");
    }
    Ok(())
}

// Keep the size and NUL checks identical for borrowed text and raw bytes.
pub(crate) fn validate_text_bytes(input: &[u8], max_bytes: usize) -> Result<(), &'static str> {
    if input.len() > max_bytes {
        return Err("artifact exceeds the byte limit");
    }
    if input.contains(&0) {
        return Err("artifact contains a NUL byte");
    }
    Ok(())
}

/// Admit text whose UTF-8 validity is already guaranteed by its Rust type.
pub fn validate_text(input: &str, max_bytes: usize) -> Result<(), &'static str> {
    validate_text_bytes(input.as_bytes(), max_bytes)
}

/// Admit up to `max_bytes` inclusive and return a borrowed, byte-exact UTF-8
/// view. Empty input is valid text; the relevant importer validates its shape.
/// Errors are static to avoid leaking evidence into a diagnostic or report.
pub fn validate_artifact(input: &[u8], max_bytes: usize) -> Result<&str, &'static str> {
    validate_text_bytes(input, max_bytes)?;
    std::str::from_utf8(input).map_err(|_| "artifact is not UTF-8 text")
}

/// Shared simple route identity for the local navigator and offline exports.
/// This is path syntax only, never URL or network authorization.
pub const MAX_ROUTE_BYTES: usize = 1024;

pub fn route_path_allowed(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && path.len() <= MAX_ROUTE_BYTES
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.~".contains(&b))
        && !path.split('/').any(|p| matches!(p, "." | ".."))
}

pub fn export_route_allowed(route: &str) -> bool {
    route.len() <= MAX_ROUTE_BYTES
        && match route.split_once('#') {
            Some((path, hash)) => route_path_allowed(path) && route_path_allowed(hash),
            None => route_path_allowed(route),
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_id_accepts_only_the_declared_alphabet() {
        for id in ["a", "0", "Case_2-7", "a-", "Z_"] {
            assert!(validate_case_id(id).is_ok());
        }
        for id in [
            "",
            "-case",
            "_case",
            "a b",
            "a/b",
            r"a\b",
            "a..b",
            "a:b",
            "a\0b",
            "a\nb",
            "a\tb",
            "aé",
            "аudit",
            "a\u{200b}",
        ] {
            assert!(validate_case_id(id).is_err());
        }
    }

    #[test]
    fn case_id_length_boundary_is_inclusive() {
        assert!(validate_case_id(&"X".repeat(64)).is_ok());
        assert!(validate_case_id(&"X".repeat(65)).is_err());
    }

    #[test]
    fn validates_bytes_not_scalar_count_and_borrows_original() {
        let input = "é\r\n";
        let text = validate_artifact(input.as_bytes(), 4).unwrap();
        assert_eq!(text, input);
        assert_eq!(text.as_ptr(), input.as_ptr());
        assert!(validate_artifact(input.as_bytes(), 3).is_err());
        assert_eq!(validate_artifact(b"", 0), Ok(""));
        assert!(validate_artifact(b"x", 0).is_err());
    }

    #[test]
    fn rejects_nul_and_invalid_utf8_without_echoing_input() {
        for bad in [
            &b"private\0value"[..],
            &b"private\xff"[..],
            &b"private\xe2\x82"[..],
            &b"\xc0\x80"[..],
        ] {
            let error = validate_artifact(bad, MAX_ARTIFACT_BYTES).unwrap_err();
            assert!(!error.contains("private"));
        }
    }

    #[test]
    fn typed_text_admission_matches_byte_admission() {
        for input in ["", "ascii", "é漢🙂", "\u{feff}line\r\n", "a\0b"] {
            for max_bytes in 0..=input.len() + 1 {
                assert_eq!(
                    validate_text(input, max_bytes),
                    validate_artifact(input.as_bytes(), max_bytes).map(|_| ())
                );
            }
        }
    }

    #[test]
    fn rejects_oversize_before_inspecting_content() {
        assert_eq!(
            validate_artifact(b"\0\xff", 1),
            Err("artifact exceeds the byte limit")
        );
        assert_eq!(MAX_ARTIFACT_BYTES, 2_097_152);
    }
}
