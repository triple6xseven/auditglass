//! Local inventory-to-advisory comparison. The operator supplies *both*
//! sources. This module does not discover components, retrieve advisories,
//! interpret version ranges, or determine exploitability.

use crate::{Finding, Severity};
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::{collections::BTreeSet, fmt, marker::PhantomData};

const MAX_INPUT_BYTES: usize = 256 * 1024;
const MAX_COMPONENTS: usize = 1024;
const MAX_ADVISORIES: usize = 2048;
const MAX_NAME_BYTES: usize = 96;
const MAX_VERSION_BYTES: usize = 64;

// Derived Deserialize structs can otherwise accept positional arrays. Require
// JSON objects at every schema level as well as duplicate/unknown field checks.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    components: Vec<Object<Component>>,
    advisories: Vec<Object<Advisory>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Component {
    name: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Advisory {
    id: String,
    name: String,
    version: String,
    severity: DeclaredSeverity,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum DeclaredSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

fn name_version_syntax(name: &str, version: &str) -> bool {
    fn token_syntax(value: &str, max_bytes: usize, separators: &[u8]) -> bool {
        let b = value.as_bytes();
        (1..=max_bytes).contains(&b.len())
            && b[0].is_ascii_alphanumeric()
            && b[b.len() - 1].is_ascii_alphanumeric()
            && b.iter()
                .all(|v| v.is_ascii_alphanumeric() || separators.contains(v))
    }
    token_syntax(name, MAX_NAME_BYTES, b"-_.") && token_syntax(version, MAX_VERSION_BYTES, b"-_.+")
}

fn cve_syntax(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, serial)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|v| v.is_ascii_digit())
        && (4..=19).contains(&serial.len())
        && serial.bytes().all(|v| v.is_ascii_digit())
}

/// Compare literal name/version pairs, with no case folding or semantic
/// version interpretation. One informational finding contains only counts and
/// the provenance/coverage limitations. Source identifiers are not emitted.
pub fn analyze(input: &str) -> Result<Vec<Finding>, &'static str> {
    if input.len() > MAX_INPUT_BYTES {
        return Err("advisory inventory exceeds 256 KiB");
    }
    let Object(inventory) = serde_json::from_str::<Object<Inventory>>(input)
        .map_err(|_| "expected only the typed advisory inventory fields")?;
    if inventory.components.len() > MAX_COMPONENTS || inventory.advisories.len() > MAX_ADVISORIES {
        return Err("advisory inventory entry limit exceeded");
    }

    let mut components = BTreeSet::new();
    for Object(component) in &inventory.components {
        if !name_version_syntax(&component.name, &component.version) {
            return Err("invalid component name or exact version syntax");
        }
        if !components.insert((component.name.as_str(), component.version.as_str())) {
            return Err("duplicate component name and version");
        }
    }

    let mut advisory_keys = BTreeSet::new();
    let mut matched_components = BTreeSet::new();
    let mut counts = [0usize; 5];
    for Object(advisory) in &inventory.advisories {
        if !cve_syntax(&advisory.id) {
            return Err("invalid CVE identifier syntax");
        }
        if !name_version_syntax(&advisory.name, &advisory.version) {
            return Err("invalid advisory name or exact version syntax");
        }
        let pair = (advisory.name.as_str(), advisory.version.as_str());
        // A CVE may have several affected component/version rows. The same
        // row twice (even with different severity) is ambiguous and rejected.
        if !advisory_keys.insert((advisory.id.as_str(), pair)) {
            return Err("duplicate advisory identifier, name and version");
        }
        if components.contains(&pair) {
            matched_components.insert(pair);
            let index = match advisory.severity {
                DeclaredSeverity::Info => 0,
                DeclaredSeverity::Low => 1,
                DeclaredSeverity::Medium => 2,
                DeclaredSeverity::High => 3,
                DeclaredSeverity::Critical => 4,
            };
            counts[index] += 1;
        }
    }

    let matched_rows: usize = counts.iter().sum();
    Ok(vec![Finding {
        id: "advisory.exact-match",
        severity: Severity::Info,
        title: "Local advisory exact-match summary",
        detail: format!(
            "{} of {} supplied component/version pairs matched {} of {} supplied advisory rows (declared info: {}, low: {}, medium: {}, high: {}, critical: {}). Matching used exact case-sensitive strings only. Advisory data is user supplied and unverified; this is not confirmation of vulnerability or exploitability, and zero matches do not establish security. No source identifiers were emitted.",
            matched_components.len(),
            components.len(),
            matched_rows,
            advisory_keys.len(),
            counts[0],
            counts[1],
            counts[2],
            counts[3],
            counts[4]
        ),
    }])
}

#[cfg(test)]
mod tests {
    use super::*;
    const EXACT: &str = r#"{"components":[{"name":"example-library","version":"1.0.0"},{"name":"example-library","version":"2.0.0"}],"advisories":[{"id":"CVE-2026-1234","name":"example-library","version":"1.0.0","severity":"medium"},{"id":"CVE-2026-1234","name":"example-library","version":"2.0.0","severity":"high"},{"id":"CVE-2026-5678","name":"example-library","version":"1.0.0","severity":"critical"},{"id":"CVE-2026-9000","name":"Example-library","version":"1.0.0","severity":"low"},{"id":"CVE-2026-9001","name":"example-library","version":"1.0","severity":"info"}]}"#;

    #[test]
    fn exact_match_counts_distinguish_components_from_advisory_rows() {
        let findings = analyze(EXACT).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "advisory.exact-match");
        assert_eq!(findings[0].severity, Severity::Info);
        let detail = &findings[0].detail;
        assert!(detail.contains("2 of 2 supplied component/version pairs matched 3 of 5"));
        assert!(detail.contains("info: 0, low: 0, medium: 1, high: 1, critical: 1"));
        assert!(!detail.contains("example-library"));
        assert!(!detail.contains("CVE-2026"));
        assert!(detail.contains("not confirmation of vulnerability"));
    }

    #[test]
    fn zero_matches_do_not_imply_security() {
        let empty = analyze(r#"{"components":[],"advisories":[]}"#).unwrap();
        assert!(
            empty[0]
                .detail
                .contains("0 of 0 supplied component/version pairs matched 0 of 0")
        );
        assert!(
            empty[0]
                .detail
                .contains("zero matches do not establish security")
        );
    }

    #[test]
    fn exact_match_has_no_version_range_or_case_normalization() {
        assert!(name_version_syntax("Example-lib", "1.0.0-rc.3+build.2"));
        let near = analyze(&EXACT.replace(
            r#""components":[{"name":"example-library","version":"1.0.0"},{"name":"example-library","version":"2.0.0"}]"#,
            r#""components":[{"name":"example-library","version":"1.0.0+build.1"}]"#
        ))
        .unwrap();
        assert!(
            near[0]
                .detail
                .contains("0 of 1 supplied component/version pairs matched 0 of 5")
        );
        assert!(analyze(&EXACT.replace("1.0.0", ">=1.0.0")).is_err());
    }

    #[test]
    fn reject_unknown_duplicate_and_nonobject_fields_at_every_level() {
        let bad_inputs = [
            r#"[[],[]]"#.to_owned(),
            r#"{"components":[["x","1"]],"advisories":[]}"#.to_owned(),
            r#"{"components":[],"advisories":[["CVE-2026-1234","x","1","high"]]}"#.to_owned(),
            r#"{"components":[],"advisories":[],"components":[]}"#.to_owned(),
            r#"{"components":[{"name":"x","name":"y","version":"1"}],"advisories":[]}"#.to_owned(),
            r#"{"components":[],"advisories":[{"id":"CVE-2026-1234","name":"x","version":"1","severity":"high","severity":"low"}]}"#.to_owned(),
            r#"{"components":[],"advisories":[],"secret":"sensitive_sample"}"#.to_owned(),
            r#"{"components":[]}"#.to_owned(),
            EXACT.replace(r#""severity":"critical""#, r#""severity":"unknown""#),
            EXACT.replace(r#""version":"2.0.0""#, r#""version":2"#),
            format!("{EXACT} null"),
        ];
        for bad in bad_inputs {
            let error = analyze(&bad).unwrap_err();
            assert!(!error.contains("sensitive_sample"));
        }
    }

    #[test]
    fn reject_duplicate_keys_even_when_severity_conflicts() {
        assert!(analyze(&EXACT.replace(
            r#""components":[{"name":"example-library","version":"1.0.0"},{"name":"example-library","version":"2.0.0"}]"#,
            r#""components":[{"name":"example-library","version":"1.0.0"},{"name":"example-library","version":"1.0.0"}]"#
        )).is_err());
        assert!(
            analyze(&EXACT.replace(
                r#""version":"2.0.0","severity":"high""#,
                r#""version":"1.0.0","severity":"high""#
            ))
            .is_err()
        );
    }

    #[test]
    fn reject_unsafe_or_unbounded_syntax_without_echoing_input() {
        for value in [
            "https://example.test/a",
            "user:secret@example.test",
            "abc@host",
            "x/y",
            "x\\y",
            ".",
            "x y",
            "x\0y",
            "xé",
            ">=1.0.0",
        ] {
            assert!(!name_version_syntax(value, "1"));
            assert!(!name_version_syntax("x", value));
        }
        for value in [
            "CVE-2026-123",
            "cve-2026-1234",
            "CVE-20-1234",
            "CVE-2026-1234-a",
            "CVE-2026-12345678901234567890",
        ] {
            assert!(!cve_syntax(value));
        }
        assert!(cve_syntax("CVE-2026-0001"));
        assert!(cve_syntax("CVE-2026-1234567"));
        assert!(analyze(&" ".repeat(MAX_INPUT_BYTES + 1)).is_err());
        assert!(!name_version_syntax(&"x".repeat(MAX_NAME_BYTES + 1), "1"));
        assert!(!name_version_syntax(
            "x",
            &"1".repeat(MAX_VERSION_BYTES + 1)
        ));
        let components = (0..=MAX_COMPONENTS)
            .map(|i| format!(r#"{{"name":"x","version":"{i}"}}"#))
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            analyze(&format!(
                r#"{{"components":[{components}],"advisories":[]}}"#
            ))
            .is_err()
        );
        let advisories = (0..=MAX_ADVISORIES)
            .map(|i| {
                format!(r#"{{"id":"CVE-2026-{i:04}","name":"x","version":"1","severity":"high"}}"#)
            })
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            analyze(&format!(
                r#"{{"components":[],"advisories":[{advisories}]}}"#
            ))
            .is_err()
        );
    }
}
