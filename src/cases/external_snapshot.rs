//! Validate the normalized v0.6 External Report projection before a case can
//! contain it. This is not a scanner-report parser, authenticity check, or
//! assessment of scan coverage, applicability, or system safety.
//!
//! The caller supplies strict, byte/node-bounded JSON with duplicate object
//! keys already rejected. Only the exact exported fields are admitted.

use serde::Serialize;
use serde_json::{Map, Value};

const MAX_RECORDS: usize = 100_000;
const MAX_COMPONENTS: usize = 100_000;
const MAX_CVES: usize = 20_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExternalSnapshot {
    pub schema: u32,
    pub format: String,
    pub summary: ExternalSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExternalSummary {
    pub records: usize,
    pub info: usize,
    pub low: usize,
    pub medium: usize,
    pub high: usize,
    pub critical: usize,
    pub unknown: usize,
    pub components: usize,
    pub result_sections: usize,
    pub cves: Vec<String>,
}

fn exact_object<'a>(
    value: &'a Value,
    keys: &[&str],
    error: &'static str,
) -> Result<&'a Map<String, Value>, &'static str> {
    let object = value.as_object().ok_or(error)?;
    if object.len() != keys.len() || !keys.iter().all(|key| object.contains_key(*key)) {
        return Err(error);
    }
    Ok(object)
}

fn count(object: &Map<String, Value>, field: &str, max: usize) -> Result<usize, &'static str> {
    object
        .get(field)
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|&n| n <= max)
        .ok_or("external summary count is invalid or exceeds its limit")
}

fn canonical_cve(value: &str) -> bool {
    let Some((year, serial)) = value.strip_prefix("CVE-").and_then(|s| s.split_once('-')) else {
        return false;
    };
    // Same exact syntactic contract as the v0.6 imports. No external
    // authority, registration status, or applicability is inferred.
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=19).contains(&serial.len())
        && serial.bytes().all(|b| b.is_ascii_digit())
}

fn cves(object: &Map<String, Value>, max: usize) -> Result<Vec<String>, &'static str> {
    let entries = object
        .get("cves")
        .and_then(Value::as_array)
        .ok_or("external summary requires a CVE array")?;
    if entries.len() > max.min(MAX_CVES) {
        return Err("external summary CVE count exceeds its limit");
    }
    let mut previous: Option<&str> = None;
    let mut result = Vec::with_capacity(entries.len());
    for entry in entries {
        let id = entry
            .as_str()
            .filter(|id| canonical_cve(id))
            .ok_or("external summary contains a noncanonical CVE ID")?;
        // The exporting importer serializes a BTreeSet. A normalized
        // snapshot therefore must already be ordered and unique, rather
        // than being silently normalized or deduplicated on case import.
        if previous.is_some_and(|last| last >= id) {
            return Err("external summary CVEs must be sorted and unique");
        }
        previous = Some(id);
        result.push(id.to_owned());
    }
    Ok(result)
}

#[derive(Clone, Copy)]
enum Source {
    CycloneDx,
    Trivy,
    Sarif,
    Zap,
}

impl Source {
    fn from_label(label: &str) -> Option<Self> {
        match label {
            "cyclonedx" => Some(Self::CycloneDx),
            "trivy" => Some(Self::Trivy),
            "sarif" => Some(Self::Sarif),
            "zap" => Some(Self::Zap),
            _ => None,
        }
    }

    // These are necessary bounds of the normalized v0.6 projections, not
    // statements about the underlying scanner or completeness of its data.
    fn max_result_sections(self) -> usize {
        match self {
            Self::CycloneDx => 1,
            Self::Trivy => 4096 * 2, // Vulnerabilities and Misconfigurations.
            Self::Sarif => 1024,     // At most one explicit results array per run.
            Self::Zap => 20_000,     // One alerts array per site.
        }
    }

    fn max_components(self) -> usize {
        match self {
            Self::CycloneDx | Self::Trivy => MAX_COMPONENTS,
            Self::Sarif | Self::Zap => 0,
        }
    }

    fn max_critical(self) -> usize {
        match self {
            Self::CycloneDx | Self::Trivy => MAX_RECORDS,
            Self::Sarif | Self::Zap => 0,
        }
    }

    fn max_cves(self, records: usize) -> usize {
        match self {
            // These importers accept at most one explicit CVE ID per
            // counted vulnerability record.
            Self::CycloneDx | Self::Trivy => records,
            // SARIF recognizes the custom cve/cves properties with a
            // combined limit of 256 candidate entries per result.
            Self::Sarif => records.saturating_mul(256),
            Self::Zap => 0,
        }
    }
}

/// Validate only the normalized External Report JSON emitted by v0.6.
/// Extra fields are rejected, including raw source-report content. Zero
/// records, with or without a supplied result section, never imply safety.
pub fn parse(value: &Value) -> Result<ExternalSnapshot, &'static str> {
    let root = exact_object(
        value,
        &["schema", "format", "summary"],
        "external snapshot has an unexpected document shape",
    )?;
    if root.get("schema").and_then(Value::as_u64) != Some(1) {
        return Err("unsupported external snapshot schema");
    }
    let format = root
        .get("format")
        .and_then(Value::as_str)
        .ok_or("invalid external snapshot format")?;
    let source = Source::from_label(format).ok_or("unsupported external snapshot format")?;
    let object = exact_object(
        root.get("summary")
            .ok_or("external snapshot requires a summary object")?,
        &[
            "records",
            "info",
            "low",
            "medium",
            "high",
            "critical",
            "unknown",
            "components",
            "result_sections",
            "cves",
        ],
        "external snapshot has an unexpected summary shape",
    )?;
    let records = count(object, "records", MAX_RECORDS)?;
    let info = count(object, "info", MAX_RECORDS)?;
    let low = count(object, "low", MAX_RECORDS)?;
    let medium = count(object, "medium", MAX_RECORDS)?;
    let high = count(object, "high", MAX_RECORDS)?;
    let critical = count(object, "critical", source.max_critical())?;
    let unknown = count(object, "unknown", MAX_RECORDS)?;
    let components = count(object, "components", source.max_components())?;
    let result_sections = count(object, "result_sections", source.max_result_sections())?;

    let total = [info, low, medium, high, critical, unknown]
        .into_iter()
        .try_fold(0usize, usize::checked_add)
        .ok_or("external summary severity count overflow")?;
    if total != records {
        return Err("external summary severity counts do not equal record count");
    }
    if result_sections == 0 && records != 0 {
        return Err("external summary cannot contain records without result sections");
    }
    if matches!(source, Source::Trivy)
        && records
            .checked_add(components)
            .is_none_or(|n| n > MAX_RECORDS)
    {
        return Err("external Trivy summary exceeds its combined row limit");
    }
    let cves = cves(object, source.max_cves(records))?;

    Ok(ExternalSnapshot {
        schema: 1,
        format: format.to_owned(),
        summary: ExternalSummary {
            records,
            info,
            low,
            medium,
            high,
            critical,
            unknown,
            components,
            result_sections,
            cves,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imports::{self, Format};
    use serde_json::json;

    fn normalized(format: &str) -> Value {
        json!({
            "schema":1,"format":format,"summary":{
                "records":0,"info":0,"low":0,"medium":0,"high":0,"critical":0,"unknown":0,
                "components":0,"result_sections":0,"cves":[]
            }
        })
    }

    fn observed(format: &str, records: usize) -> Value {
        let mut value = normalized(format);
        value["summary"]["records"] = json!(records);
        value["summary"]["high"] = json!(records);
        value["summary"]["result_sections"] = json!(1);
        value
    }

    #[test]
    fn actual_normalized_exports_roundtrip_without_source_content() {
        for (format, input) in [
            (
                Format::CycloneDx,
                json!({"bomFormat":"CycloneDX","specVersion":"1.6",
                    "components":[{"type":"library","name":"PRIVATE-ARTIFACT"}],
                    "vulnerabilities":[{"id":"CVE-2026-1234","ratings":[{"severity":"high"}]}]}),
            ),
            (
                Format::Trivy,
                json!({"SchemaVersion":2,"Results":[{"Packages":[{"Name":"PRIVATE-ARTIFACT"}],
                    "Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1234","Severity":"CRITICAL"}],
                    "Misconfigurations":[{"Status":"FAIL","Severity":"LOW"}]}]}),
            ),
            (
                Format::Sarif,
                json!({"version":"2.1.0","runs":[{"results":[
                    {"level":"note","properties":{"cves":["CVE-2026-1234","CVE-2026-4567"]},
                     "message":{"text":"PRIVATE-ARTIFACT"}}
                ]}]}),
            ),
            (
                Format::Zap,
                json!({"site":[{"alerts":[{"riskcode":"1","name":"PRIVATE-ARTIFACT"}]}]}),
            ),
        ] {
            let exported = imports::parse(format, &input.to_string()).unwrap();
            let value = serde_json::to_value(exported).unwrap();
            let snapshot = parse(&value).unwrap();
            assert_eq!(serde_json::to_value(&snapshot).unwrap(), value);
            assert!(
                !serde_json::to_string(&snapshot)
                    .unwrap()
                    .contains("PRIVATE")
            );
        }
    }

    #[test]
    fn absent_and_explicit_empty_sections_and_component_only_are_distinct() {
        for format in ["cyclonedx", "trivy", "sarif", "zap"] {
            let absent = normalized(format);
            let mut empty = absent.clone();
            empty["summary"]["result_sections"] = json!(1);
            assert_eq!(parse(&absent).unwrap().summary.result_sections, 0);
            assert_eq!(parse(&empty).unwrap().summary.result_sections, 1);
            assert_eq!(parse(&empty).unwrap().summary.records, 0);
        }
        for format in ["cyclonedx", "trivy"] {
            let mut components = normalized(format);
            components["summary"]["components"] = json!(MAX_COMPONENTS);
            let summary = parse(&components).unwrap().summary;
            assert_eq!(summary.components, MAX_COMPONENTS);
            assert_eq!(summary.result_sections, 0);
        }
        let mut absent_but_counted = observed("sarif", 1);
        absent_but_counted["summary"]["result_sections"] = json!(0);
        assert!(parse(&absent_but_counted).is_err());
        let mut absent_but_cve = normalized("sarif");
        absent_but_cve["summary"]["cves"] = json!(["CVE-2026-1234"]);
        assert!(parse(&absent_but_cve).is_err());
        absent_but_cve["summary"]["result_sections"] = json!(1);
        assert!(parse(&absent_but_cve).is_err());
    }

    #[test]
    fn exact_shape_and_counts_reject_malformed_or_extra_data() {
        for invalid in [
            json!([]),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6"}),
            json!({"version":"2.1.0","runs":[]}),
            normalized("SARIF"),
            normalized("PRIVATE-FORMAT"),
        ] {
            assert!(!parse(&invalid).unwrap_err().contains("PRIVATE"));
        }
        let original = observed("sarif", 1);
        let mut extra = original.clone();
        extra["PRIVATE-TARGET"] = json!("PRIVATE-URL");
        assert!(!parse(&extra).unwrap_err().contains("PRIVATE"));
        let mut extra = original.clone();
        extra["summary"]["PRIVATE-MESSAGE"] = json!("PRIVATE-CONTENT");
        assert!(!parse(&extra).unwrap_err().contains("PRIVATE"));
        let mut missing = original.clone();
        missing["summary"]
            .as_object_mut()
            .unwrap()
            .remove("unknown");
        assert!(parse(&missing).is_err());
        for schema in [json!(2), json!("1"), json!(1.0), json!(null)] {
            let mut invalid = original.clone();
            invalid["schema"] = schema;
            assert!(parse(&invalid).is_err());
        }
        for count in [
            json!(-1),
            json!(1.0),
            json!("1"),
            json!(true),
            json!(null),
            json!(u64::MAX),
            json!(MAX_RECORDS + 1),
        ] {
            let mut invalid = original.clone();
            invalid["summary"]["records"] = count;
            assert!(parse(&invalid).is_err());
        }
        let mut inconsistent = original;
        inconsistent["summary"]["unknown"] = json!(1);
        assert!(parse(&inconsistent).is_err());
    }

    #[test]
    fn cves_must_be_exact_canonical_sorted_unique_with_no_silent_repair() {
        let original = observed("sarif", 2);
        let mut valid = original.clone();
        valid["summary"]["cves"] = json!(["CVE-2025-0001", "CVE-2026-1234567890123456789"]);
        assert_eq!(parse(&valid).unwrap().summary.cves.len(), 2);
        for cves in [
            json!("CVE-2026-1234"),
            json!([42]),
            json!(["cve-2026-1234"]),
            json!([" CVE-2026-1234"]),
            json!(["CVE-26-1234"]),
            json!(["CVE-2026-123"]),
            json!(["CVE-2026-1234-extra"]),
            json!(["CVE-2026-12345678901234567890"]),
            json!(["CVE-2026-1234", "CVE-2026-1234"]),
            json!(["CVE-2026-1234", "CVE-2025-0001"]),
        ] {
            let mut invalid = original.clone();
            invalid["summary"]["cves"] = cves;
            assert!(parse(&invalid).is_err());
        }
    }

    #[test]
    fn source_specific_bounds_preserve_original_importer_contracts() {
        for (format, max_sections) in [
            ("cyclonedx", 1),
            ("trivy", 8192),
            ("sarif", 1024),
            ("zap", 20_000),
        ] {
            let mut valid = normalized(format);
            valid["summary"]["result_sections"] = json!(max_sections);
            assert!(parse(&valid).is_ok());
            valid["summary"]["result_sections"] = json!(max_sections + 1);
            assert!(parse(&valid).is_err());
            assert!(parse(&observed(format, MAX_RECORDS)).is_ok());
            assert!(parse(&observed(format, MAX_RECORDS + 1)).is_err());
        }
        for format in ["sarif", "zap"] {
            let mut invalid = observed(format, 1);
            invalid["summary"]["components"] = json!(1);
            assert!(parse(&invalid).is_err());
            let mut invalid = observed(format, 1);
            invalid["summary"]["high"] = json!(0);
            invalid["summary"]["critical"] = json!(1);
            assert!(parse(&invalid).is_err());
        }
        let mut zap = observed("zap", 1);
        zap["summary"]["cves"] = json!(["CVE-2026-1234"]);
        assert!(parse(&zap).is_err());
        for format in ["cyclonedx", "trivy"] {
            let mut invalid = observed(format, 1);
            invalid["summary"]["cves"] = json!(["CVE-2025-0001", "CVE-2026-1234"]);
            assert!(parse(&invalid).is_err());
        }
        let mut trivy = observed("trivy", MAX_RECORDS - 1);
        trivy["summary"]["components"] = json!(1);
        assert!(parse(&trivy).is_ok());
        trivy["summary"]["components"] = json!(2);
        assert!(parse(&trivy).is_err());
        let mut sarif = observed("sarif", 1);
        sarif["summary"]["cves"] = json!(
            (0..256)
                .map(|i| format!("CVE-2026-{:04}", i + 1000))
                .collect::<Vec<_>>()
        );
        assert!(parse(&sarif).is_ok());
        sarif["summary"]["cves"]
            .as_array_mut()
            .unwrap()
            .push(json!("CVE-2026-9999"));
        assert!(parse(&sarif).is_err());
    }

    #[test]
    fn aggregate_unique_cve_limit_is_inclusive() {
        let mut valid = observed("sarif", MAX_CVES);
        valid["summary"]["cves"] = json!(
            (0..MAX_CVES)
                .map(|n| format!("CVE-2026-{:05}", 10_000 + n))
                .collect::<Vec<_>>()
        );
        assert_eq!(parse(&valid).unwrap().summary.cves.len(), MAX_CVES);
        valid["summary"]["cves"]
            .as_array_mut()
            .unwrap()
            .push(json!("CVE-2026-99999"));
        assert!(parse(&valid).is_err());
    }
}
