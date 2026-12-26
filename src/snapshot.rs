//! Strict local import of AuditGlass v1 JSON reports for comparison.
//!
//! A snapshot preserves only a case label, rule IDs, severity levels and
//! canonical supplied indicators; free-text titles and details are discarded.
//! The schema is a comparison input contract, not proof of report authenticity.

use crate::{Severity, intel, scope};
use serde::Deserialize;
use serde::de::{Error as _, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer};
use std::collections::{BTreeMap, BTreeSet};
use std::{fmt, marker::PhantomData};

const MAX_FINDINGS: usize = 1024;
// Reports include JSON and typed-prefix overhead beyond the 2 MiB raw input cap.
pub const MAX_REPORT_BYTES: usize = 12 * 1024 * 1024;
const MAX_INDICATORS: usize = scope::MAX_ARTIFACT_BYTES / 3 + 1;
// v1's generated title/detail strings are much smaller. Check byte length
// before discarding them and avoid retaining them in any parsed structure.
const MAX_TITLE_BYTES: usize = 512;
const MAX_DETAIL_BYTES: usize = 4096;
const MAX_INDICATOR_BYTES: usize = 260; // "domain:" + 253-byte DNS name

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub case_id: String,
    pub findings: BTreeMap<String, Severity>,
    pub indicators: BTreeSet<String>,
}

// serde-derived structs accept positional arrays as well as named maps in
// JSON by default. Force object form at both schema levels, preserving duplicate
// keys for the inner derive to reject (a serde_json::Value intermediary would
// silently discard duplicate fields).
struct Object<T>(T);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(ObjectVisitor(PhantomData))
    }
}

// Stop consuming oversized arrays instead of accepting every element before
// checking the limit. The enclosing artifact also has an independent byte cap.
struct BoundedVec<T, const MAX: usize>(Vec<T>);
impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for BoundedVec<T, MAX> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct BoundedVisitor<T, const MAX: usize>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for BoundedVisitor<T, MAX> {
            type Value = BoundedVec<T, MAX>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array within the item limit")
            }

            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
                let mut values = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX));
                while let Some(value) = seq.next_element()? {
                    if values.len() >= MAX {
                        return Err(S::Error::custom("report item limit exceeded"));
                    }
                    values.push(value);
                }
                Ok(BoundedVec(values))
            }
        }
        d.deserialize_seq(BoundedVisitor::<T, MAX>(PhantomData))
    }
}

// Require a correctly typed string, but never construct a String from the raw
// display text. A deserializer may still need transient unescaping storage.
struct DiscardText<const MAX: usize>;
impl<'de, const MAX: usize> Deserialize<'de> for DiscardText<MAX> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct TextVisitor<const MAX: usize>;
        impl<const MAX: usize> Visitor<'_> for TextVisitor<MAX> {
            type Value = DiscardText<MAX>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string within the display-text byte limit")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.len() > MAX {
                    return Err(E::custom("report display text exceeds byte limit"));
                }
                Ok(DiscardText)
            }
        }
        d.deserialize_str(TextVisitor::<MAX>)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFinding {
    id: String,
    severity: String,
    #[serde(rename = "title")]
    _title: DiscardText<MAX_TITLE_BYTES>,
    #[serde(rename = "detail")]
    _detail: DiscardText<MAX_DETAIL_BYTES>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReport {
    schema: u32,
    case_id: String,
    findings: BoundedVec<Object<RawFinding>, MAX_FINDINGS>,
    indicators: BoundedVec<String, MAX_INDICATORS>,
}

fn valid_id(id: &str) -> bool {
    // IDs are emitted by our registered rules only. A report importer cannot
    // use a syntactically valid but arbitrary ID to smuggle text into a diff.
    matches!(
        id,
        "hsts.absent"
            | "hsts.age"
            | "hsts.multiple"
            | "mime.nosniff"
            | "doc.type-unknown"
            | "doc.csp"
            | "doc.framing"
            | "doc.referrer-wide"
            | "doc.referrer-default"
            | "cookie.unparsed"
            | "cookie.secure"
            | "cookie.httponly"
            | "cookie.samesite"
            | "cookie.none-insecure"
            | "browser.insecure-context"
            | "browser.mixed-content"
            | "browser.insecure-forms"
            | "browser.third-party-scripts"
            | "browser.third-party-cookies"
            | "advisory.exact-match"
    )
}

fn canonical_indicator(indicator: &str) -> bool {
    if indicator.len() > MAX_INDICATOR_BYTES {
        return false;
    }
    let Some((kind, value)) = indicator.split_once(':') else {
        return false;
    };
    if !matches!(kind, "domain" | "ip" | "sha256") {
        return false;
    }
    intel::normalize_one(value).as_deref() == Some(indicator)
}

/// Strictly parse a local v1 report. The 12 MiB report cap allows for JSON
/// overhead of bounded 2 MiB source inputs; arrays and fields are also bounded.
/// Input and parser diagnostics are never embedded in an error message.
pub fn parse(input: &str) -> Result<Snapshot, &'static str> {
    scope::validate_artifact(input.as_bytes(), MAX_REPORT_BYTES)?;
    let Object(raw): Object<RawReport> =
        serde_json::from_str(input).map_err(|_| "invalid or oversized AuditGlass JSON report")?;
    if raw.schema != 1 {
        return Err("unsupported AuditGlass report schema");
    }
    scope::validate_case_id(&raw.case_id)?;
    let mut findings = BTreeMap::new();
    for Object(finding) in raw.findings.0 {
        if !valid_id(&finding.id) {
            return Err("invalid AuditGlass finding ID");
        }
        let severity = match finding.severity.as_str() {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            _ => return Err("invalid AuditGlass finding severity"),
        };
        if findings.insert(finding.id, severity).is_some() {
            return Err("duplicate AuditGlass finding ID");
        }
    }
    let mut indicators = BTreeSet::new();
    for indicator in raw.indicators.0 {
        if !canonical_indicator(&indicator) {
            return Err("invalid or noncanonical AuditGlass indicator");
        }
        if !indicators.insert(indicator) {
            return Err("duplicate AuditGlass indicator");
        }
    }
    Ok(Snapshot {
        case_id: raw.case_id,
        findings,
        indicators,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const EMPTY: &str = r#"{"schema":1,"case_id":"case-A","findings":[],"indicators":[]}"#;

    fn finding(id: &str, severity: &str) -> serde_json::Value {
        json!({"id":id,"severity":severity,"title":"title","detail":"detail"})
    }

    fn report(findings: serde_json::Value, indicators: serde_json::Value) -> String {
        json!({"schema":1,"case_id":"case-A","findings":findings,"indicators":indicators})
            .to_string()
    }

    #[test]
    fn imports_generated_v1_report_without_retaining_display_text() {
        let analyzed = crate::analyze(crate::Inputs {
            case_id: "case-A",
            headers: Some("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"),
            browser: None,
            indicators: Some("EXAMPLE.test\n2001:0DB8::1"),
        })
        .unwrap();
        let snapshot = parse(&serde_json::to_string(&analyzed).unwrap()).unwrap();
        assert_eq!(snapshot.case_id, analyzed.case_id);
        assert_eq!(
            snapshot.findings,
            analyzed
                .findings
                .iter()
                .map(|f| (f.id.to_owned(), f.severity))
                .collect::<BTreeMap<_, _>>()
        );
        assert_eq!(
            snapshot.indicators,
            analyzed.indicators.into_iter().collect::<BTreeSet<_>>()
        );

        let f = json!({"id":"doc.csp","severity":"info",
            "title":"<script>PRIVATE-TITLE</script>","detail":"PRIVATE-DETAIL\n\u{202e}"});
        let s = parse(&report(json!([f]), json!([]))).unwrap();
        let display = format!("{s:?}");
        assert!(!display.contains("PRIVATE"));
        assert_eq!(s.findings["doc.csp"], Severity::Info);
    }

    #[test]
    fn rejects_wrong_shape_missing_fields_unknown_fields_and_duplicate_fields() {
        assert!(parse(EMPTY).unwrap().findings.is_empty());
        for malformed in [
            r#"[1,"case-A",[],[]]"#,
            r#"{"schema":1,"case_id":"case-A","findings":[["cookie.secure","info","t","d"]],"indicators":[]}"#,
            r#"{"schema":1,"case_id":"case-A","findings":{},"indicators":[]}"#,
            r#"{"schema":1,"case_id":"case-A","findings":[],"indicators":{}}"#,
            r#"{"schema":1,"case_id":"case-A","findings":[]}"#,
            r#"{"schema":1,"case_id":"case-A","findings":[],"indicators":[],"PRIVATE":0}"#,
            r#"{"schema":1,"schema":1,"case_id":"case-A","findings":[],"indicators":[]}"#,
            r#"{"schema":1,"case_id":"case-A","case\u005fid":"case-B","findings":[],"indicators":[]}"#,
            r#"{"schema":1,"case_id":"case-A","findings":[{"id":"cookie.secure","id":"cookie.httponly","severity":"info","title":"t","detail":"d"}],"indicators":[]}"#,
            r#"{"schema":1,"case_id":"case-A","findings":[{"id":"cookie.secure","severity":"info","title":"t","detail":"d","other":null}],"indicators":[]}"#,
            r#"{"schema":1,"case_id":"case-A","findings":[{"id":"cookie.secure","severity":"info","title":"t"}],"indicators":[]}"#,
            r#"{"schema":1,"case_id":"case-A","findings":[{"id":"cookie.secure","severity":"info","title":[],"detail":"d"}],"indicators":[]}"#,
            r#"{"schema":1,"case_id":"case-A","findings":[{"id":"cookie.secure","severity":{"info":null},"title":"t","detail":"d"}],"indicators":[]}"#,
            r#"{"schema":2,"case_id":"case-A","findings":[],"indicators":[]}"#,
            r#"{"schema":"1","case_id":"case-A","findings":[],"indicators":[]}"#,
            r#"{"schema":1,"case_id":"","findings":[],"indicators":[]}"#,
            r#"{"schema":1,"case_id":"bad/case","findings":[],"indicators":[]}"#,
            r#"{"schema":1,"case_id":"case-A","findings":[],"indicators":[]} {}"#,
        ] {
            let error = parse(malformed).unwrap_err();
            assert!(!error.contains("PRIVATE"), "input echoed in error");
        }
    }

    #[test]
    fn rule_id_and_severity_are_exact_and_duplicate_ids_rejected() {
        let ok = report(
            json!([
                finding("hsts.absent", "info"),
                finding("doc.csp", "low"),
                finding("cookie.secure", "medium"),
                finding("advisory.exact-match", "high")
            ]),
            json!([]),
        );
        assert_eq!(parse(&ok).unwrap().findings.len(), 4);
        for id in [
            "",
            ".",
            "rule",
            ".x",
            "rule.",
            "rule..x",
            "rule.X",
            "rule/x",
            "rule.synthetic-secret-marker",
            "cookie.secure\n",
            "rule.é",
        ] {
            let error = parse(&report(json!([finding(id, "low")]), json!([]))).unwrap_err();
            assert!(
                !error.contains("synthetic-secret-marker"),
                "unexpected raw ID"
            );
        }
        for severity in ["", "LOW", "critical", "high "] {
            assert!(
                parse(&report(
                    json!([finding("cookie.secure", severity)]),
                    json!([])
                ))
                .is_err()
            );
        }
        assert!(
            parse(&report(
                json!([
                    finding("cookie.secure", "low"),
                    finding("cookie.secure", "high")
                ]),
                json!([])
            ))
            .is_err()
        );
    }

    #[test]
    fn indicators_must_be_unique_and_already_canonical() {
        let hash = format!("sha256:{}", "ab".repeat(32));
        let valid = json!([
            "ip:2001:db8::1",
            "domain:example.test",
            "ip:192.0.2.1",
            hash
        ]);
        assert_eq!(
            parse(&report(json!([]), valid)).unwrap().indicators.len(),
            4
        );
        for indicator in [
            "",
            "example.test",
            "domain:EXAMPLE.test",
            "domain:example.test.",
            "ip:2001:0db8::1",
            "ip:192.0.2.01",
            "ip:192.0.2.1\n",
            "domain:example.test\nother.test",
            "domain:foo@example.test",
            "sha256:abcd",
            "url:https://example.test",
            "IP:192.0.2.1",
            "domain:example.test\r",
        ] {
            assert!(
                parse(&report(json!([]), json!([indicator]))).is_err(),
                "{indicator:?}"
            );
        }
        assert!(
            parse(&report(
                json!([]),
                json!([format!("sha256:{}", "AB".repeat(32))])
            ))
            .is_err()
        );
        assert!(
            parse(&report(
                json!([]),
                json!(["domain:example.test", "domain:example.test"])
            ))
            .is_err()
        );
        let label = "a".repeat(63);
        let longest = format!("domain:{label}.{label}.{label}.{}", "z".repeat(61));
        assert_eq!(longest.len(), MAX_INDICATOR_BYTES);
        assert!(parse(&report(json!([]), json!([longest]))).is_ok());
    }

    #[test]
    fn enforces_artifact_arrays_and_display_text_limits() {
        let mut f = finding("cookie.secure", "low");
        f["title"] = json!("é".repeat(MAX_TITLE_BYTES / 2));
        f["detail"] = json!("x".repeat(MAX_DETAIL_BYTES));
        assert!(parse(&report(json!([f.clone()]), json!([]))).is_ok());
        f["detail"] = json!("x".repeat(MAX_DETAIL_BYTES + 1));
        assert!(parse(&report(json!([f]), json!([]))).is_err());
        let mut f = finding("cookie.secure", "low");
        f["title"] = json!("é".repeat(MAX_TITLE_BYTES / 2 + 1));
        assert!(parse(&report(json!([f]), json!([]))).is_err());
        assert!(parse(&format!("{}{}", EMPTY, " ".repeat(MAX_REPORT_BYTES))).is_err());
        assert!(serde_json::from_str::<BoundedVec<u8, 2>>("[1,2]").is_ok());
        assert!(serde_json::from_str::<BoundedVec<u8, 2>>("[1,2,3]").is_err());
    }

    #[test]
    fn imports_large_real_generated_report_beyond_source_byte_cap() {
        let input = (0..100_000)
            .map(|i| format!("test-{i:06}.example\n"))
            .collect::<String>();
        assert!(input.len() < scope::MAX_ARTIFACT_BYTES);
        let analyzed = crate::analyze(crate::Inputs {
            case_id: "large-case",
            headers: None,
            browser: None,
            indicators: Some(&input),
        })
        .unwrap();
        let exported = serde_json::to_string_pretty(&analyzed).unwrap();
        assert!(exported.len() > scope::MAX_ARTIFACT_BYTES);
        let imported = parse(&exported).unwrap();
        assert_eq!(imported.indicators.len(), 100_000);
        assert!(crate::receipt::create(&exported).is_ok());
    }
}
