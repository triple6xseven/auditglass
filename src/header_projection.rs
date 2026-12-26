//! Strict import of the DevTools companion's privacy-filtered header envelope.
//! Values are already normalized by the producer; import validates that exact
//! vocabulary rather than accepting arbitrary header syntax. Coverage flags
//! are supplied claims, not proof of capture completeness or authenticity.
//! CSP/cookie values, URLs, request data, and arbitrary text are not admitted.

use crate::imports;
use serde_json::{Map, Value};
use std::fmt::Write;

const MAX_ENVELOPE_BYTES: usize = 32 * 1024;
const MAX_FIELDS: usize = 32;
const MAX_VALUE_BYTES: usize = 512;
const MAX_BLOCK_BYTES: usize = 8192;

// Keep these canonical vocabularies aligned with extension/panel.js.
const MEDIA_TYPES: &[&str] = &[
    "text/html",
    "application/xhtml+xml",
    "text/plain",
    "text/css",
    "text/javascript",
    "application/javascript",
    "application/json",
    "application/problem+json",
    "application/ld+json",
    "application/xml",
    "text/xml",
    "application/pdf",
    "application/wasm",
    "application/octet-stream",
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/avif",
    "image/x-icon",
    "font/woff",
    "font/woff2",
];
const REFERRER_POLICIES: &[&str] = &[
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

#[derive(Debug)]
pub(crate) struct Projection {
    pub(crate) limited: bool,
    pub(crate) edited: bool,
    /// A synthetic parser envelope, not the actual HTTP protocol or capture.
    /// Repeated field rows retain their supplied order/multiplicity so the
    /// analyzer may detect duplicates. Duplicate JSON object keys are invalid.
    pub(crate) header_text: String,
}

fn object<'a>(value: &'a Value, fields: &[&str]) -> Result<&'a Map<String, Value>, &'static str> {
    let map = value
        .as_object()
        .ok_or("expected header projection object")?;
    if map.len() != fields.len() || fields.iter().any(|key| !map.contains_key(*key)) {
        return Err("invalid header projection object fields");
    }
    Ok(map)
}

fn hsts(value: &str) -> bool {
    let mut has_age = false;
    for directive in value.split("; ") {
        match directive {
            "includeSubDomains" | "preload" => {}
            other => {
                let Some(age) = other.strip_prefix("max-age=") else {
                    return false;
                };
                if !(1..=16).contains(&age.len()) || !age.bytes().all(|b| b.is_ascii_digit()) {
                    return false;
                }
                // The producer preserves duplicate directives. Admit them as
                // observations, not endorsements, so analysis can flag them.
                has_age = true;
            }
        }
    }
    has_age
}

fn permitted(name: &str, value: &str) -> bool {
    if value.is_empty()
        || value.len() > MAX_VALUE_BYTES
        || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return false;
    }
    match name {
        "Content-Type" => MEDIA_TYPES.contains(&value),
        "Strict-Transport-Security" => hsts(value),
        "X-Content-Type-Options" => value == "nosniff",
        "X-Frame-Options" => matches!(value, "DENY" | "SAMEORIGIN"),
        "Referrer-Policy" => value
            .split(", ")
            .all(|part| REFERRER_POLICIES.contains(&part)),
        _ => false,
    }
}

pub(crate) fn parse(input: &str) -> Result<Projection, &'static str> {
    let value = imports::strict_value(input, MAX_ENVELOPE_BYTES)?;
    let map = object(
        &value,
        &["schema", "kind", "status", "limited", "edited", "fields"],
    )?;
    if map["schema"].as_u64() != Some(1)
        || map["kind"].as_str() != Some("auditglass-header-projection")
    {
        return Err("unsupported header projection schema or kind");
    }
    let status = map["status"]
        .as_u64()
        .filter(|s| (200..=599).contains(s))
        .ok_or("invalid header projection status")?;
    let limited = map["limited"]
        .as_bool()
        .ok_or("invalid header projection limited flag")?;
    let edited = map["edited"]
        .as_bool()
        .ok_or("invalid header projection edited flag")?;
    let rows = map["fields"]
        .as_array()
        .ok_or("expected header projection field array")?;
    if rows.len() > MAX_FIELDS {
        return Err("header projection field count exceeds limit");
    }
    // Validate *all* rows and total resulting bytes before constructing a
    // plain-text analyzer input. No arbitrary values survive validation.
    let mut fields = Vec::with_capacity(rows.len());
    let mut block_bytes = 14; // "HTTP/1.1 nnn\n\n"
    for row in rows {
        let fields_map = object(row, &["name", "value"])?;
        let name = fields_map["name"]
            .as_str()
            .ok_or("invalid projected field name")?;
        let value = fields_map["value"]
            .as_str()
            .ok_or("invalid projected field value")?;
        if !permitted(name, value) {
            return Err("unrecognized or noncanonical projected field");
        }
        block_bytes += name.len() + 2 + value.len() + 1;
        if block_bytes > MAX_BLOCK_BYTES {
            return Err("header projection block exceeds limit");
        }
        fields.push((name, value));
    }
    let mut header_text = String::with_capacity(block_bytes);
    writeln!(header_text, "HTTP/1.1 {status}").map_err(|_| "cannot encode header projection")?;
    for (name, value) in fields {
        writeln!(header_text, "{name}: {value}").map_err(|_| "cannot encode header projection")?;
    }
    header_text.push('\n');
    Ok(Projection {
        limited,
        edited,
        header_text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn document(fields: Value) -> Value {
        json!({
            "schema":1,"kind":"auditglass-header-projection","status":200,
            "limited":false,"edited":false,"fields":fields
        })
    }
    fn row(name: &str, value: &str) -> Value {
        json!({"name":name,"value":value})
    }

    #[test]
    fn projects_canonical_fields_preserving_order_and_duplicates() {
        let input = document(json!([
            row("Content-Type", "text/html"),
            row(
                "Strict-Transport-Security",
                "max-age=0001; includeSubDomains; preload"
            ),
            row(
                "Strict-Transport-Security",
                "max-age=0; max-age=9999999999999999"
            ),
            row("X-Content-Type-Options", "nosniff"),
            row("X-Frame-Options", "SAMEORIGIN"),
            row(
                "Referrer-Policy",
                "no-referrer, strict-origin-when-cross-origin"
            )
        ]));
        let actual = parse(&input.to_string()).unwrap();
        assert!(!actual.limited && !actual.edited);
        assert_eq!(
            actual.header_text,
            "HTTP/1.1 200\nContent-Type: text/html\nStrict-Transport-Security: max-age=0001; includeSubDomains; preload\nStrict-Transport-Security: max-age=0; max-age=9999999999999999\nX-Content-Type-Options: nosniff\nX-Frame-Options: SAMEORIGIN\nReferrer-Policy: no-referrer, strict-origin-when-cross-origin\n\n"
        );
        for media in MEDIA_TYPES {
            assert!(parse(&document(json!([row("Content-Type", media)])).to_string()).is_ok());
        }
        for policy in REFERRER_POLICIES {
            assert!(parse(&document(json!([row("Referrer-Policy", policy)])).to_string()).is_ok());
        }
    }

    #[test]
    fn flags_required_and_explicit_empty_projection_is_valid() {
        for (limited, edited) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut input = document(json!([]));
            input["status"] = json!(204);
            input["limited"] = json!(limited);
            input["edited"] = json!(edited);
            let parsed = parse(&input.to_string()).unwrap();
            assert_eq!((parsed.limited, parsed.edited), (limited, edited));
            assert_eq!(parsed.header_text, "HTTP/1.1 204\n\n");
        }
        let mut input = document(json!([]));
        input["limited"] = json!("false");
        assert!(parse(&input.to_string()).is_err());
        input["limited"] = json!(false);
        input.as_object_mut().unwrap().remove("edited");
        assert!(parse(&input.to_string()).is_err());
    }

    #[test]
    fn rejects_noncanonical_or_secret_bearing_fields_without_echo() {
        for (name, value) in [
            ("Content-Security-Policy", "PRIVATE_MARKER"),
            ("Set-Cookie", "PRIVATE_MARKER"),
            ("Authorization", "PRIVATE_MARKER"),
            ("Location", "https://private.invalid/PRIVATE_MARKER"),
            ("Content-Type", "text/html; token=PRIVATE_MARKER"),
            ("content-type", "text/html"),
            ("Content-Type", "TEXT/HTML"),
            ("Content-Type", "text/html "),
            ("Strict-Transport-Security", "max-age=\"123\""),
            ("Strict-Transport-Security", "max-age=123;includesubdomains"),
            ("Strict-Transport-Security", "includeSubDomains"),
            ("Strict-Transport-Security", "max-age=12345678901234567"),
            (
                "Strict-Transport-Security",
                "max-age=123; unknown=PRIVATE_MARKER",
            ),
            ("X-Frame-Options", "deny"),
            ("X-Frame-Options", "DENY\nPRIVATE_MARKER"),
            ("X-Content-Type-Options", "nosniff\u{0}"),
            ("Referrer-Policy", "no-referrer,strict-origin"),
            ("Referrer-Policy", "no-referrer, "),
            ("Referrer-Policy", "no-referrér"),
            (
                "Referrer-Policy",
                "no-referrer, https://private.invalid/PRIVATE_MARKER",
            ),
        ] {
            let error = parse(&document(json!([row(name, value)])).to_string()).unwrap_err();
            assert!(!error.contains("PRIVATE_MARKER") && !error.contains("private.invalid"));
        }
    }

    #[test]
    fn validates_exact_shape_status_and_counts() {
        let base = document(json!([]));
        for invalid_status in [
            json!(199),
            json!(600),
            json!(-1),
            json!(200.0),
            json!("200"),
            json!(null),
        ] {
            let mut input = base.clone();
            input["status"] = invalid_status;
            assert!(parse(&input.to_string()).is_err());
        }
        for valid_status in [200, 599] {
            let mut input = base.clone();
            input["status"] = json!(valid_status);
            assert!(parse(&input.to_string()).is_ok());
        }
        let mut input = base.clone();
        input["schema"] = json!(2);
        assert!(parse(&input.to_string()).is_err());
        input = base.clone();
        input["kind"] = json!("unknown");
        assert!(parse(&input.to_string()).is_err());
        input = base.clone();
        input["secret"] = json!("PRIVATE_MARKER");
        assert_eq!(
            parse(&input.to_string()).unwrap_err(),
            "invalid header projection object fields"
        );
        assert!(parse(&document(json!({})).to_string()).is_err());
        assert!(
            parse(
                &document(
                    json!([{"name":"Content-Type","value":"text/html","secret":"PRIVATE_MARKER"}])
                )
                .to_string()
            )
            .is_err()
        );
        let duplicate_root = base.to_string().replacen('{', "{\"schema\":1,", 1);
        assert!(parse(&duplicate_root).is_err());
        let duplicate_nested = base.to_string().replace(
            "[]",
            r#"[{"name":"Content-Type","name":"Referrer-Policy","value":"text/html"}]"#,
        );
        assert!(parse(&duplicate_nested).is_err());
        assert!(parse(&(base.to_string() + "{}")).is_err());
        let full = document(json!(vec![row("Content-Type", "text/html"); MAX_FIELDS]));
        assert!(parse(&full.to_string()).is_ok());
        let over = document(json!(vec![
            row("Content-Type", "text/html");
            MAX_FIELDS + 1
        ]));
        assert!(parse(&over.to_string()).is_err());
    }

    #[test]
    fn size_and_canonical_value_limits() {
        let base = document(json!([])).to_string();
        let exact = format!("{}{}", " ".repeat(MAX_ENVELOPE_BYTES - base.len()), base);
        assert!(parse(&exact).is_ok());
        assert!(parse(&(exact + " ")).is_err());
        let long = ("max-age=1234567890123456; ".repeat(20) + "max-age=1")
            .trim_end()
            .to_owned();
        assert!(long.len() > MAX_VALUE_BYTES);
        assert!(
            parse(&document(json!([row("Strict-Transport-Security", &long)])).to_string()).is_err()
        );
        let almost_max = "max-age=1234567890123456; ".repeat(18) + "max-age=1";
        assert!(almost_max.len() <= MAX_VALUE_BYTES);
        assert!(
            parse(&document(json!([row("Strict-Transport-Security", &almost_max)])).to_string())
                .is_ok()
        );
        let too_large_block = document(json!(vec![
            row("Strict-Transport-Security", &almost_max);
            MAX_FIELDS
        ]));
        assert_eq!(
            parse(&too_large_block.to_string()).unwrap_err(),
            "header projection block exceeds limit"
        );
    }
}
