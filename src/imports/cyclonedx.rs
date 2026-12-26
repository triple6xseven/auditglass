//! Focused offline CycloneDX JSON 1.5/1.6 summary importer, based on the
//! official schemas (https://cyclonedx.org/schema/bom-1.5.schema.json and
//! https://cyclonedx.org/schema/bom-1.6.schema.json). This is not a full
//! JSON Schema validator; the common importer bounds raw JSON bytes/nodes
//! and rejects duplicate object keys before handing us a Value. Here we
//! validate the fields we consume and independently bound traversal/output.
//! No component names, metadata, source URLs, or external references escape.

use super::Summary;
use serde_json::{Map, Value};

const MAX_COMPONENTS: usize = 100_000;
const MAX_RECORDS: usize = 100_000;
const MAX_CVES: usize = 20_000;
const MAX_COMPONENT_DEPTH: usize = 32;
const MAX_RATINGS_PER_RECORD: usize = 256;
const MAX_RATINGS_TOTAL: usize = 200_000;
const MAX_SELECTED_STRING_BYTES: usize = 4096;

type Object = Map<String, Value>;

fn object(value: &Value) -> Result<&Object, &'static str> {
    value.as_object().ok_or("expected a CycloneDX object")
}

fn array_field<'a>(object: &'a Object, key: &str) -> Result<Option<&'a [Value]>, &'static str> {
    object
        .get(key)
        .map(|value| {
            value
                .as_array()
                .map(Vec::as_slice)
                .ok_or("invalid CycloneDX array field")
        })
        .transpose()
}

fn bounded_string(value: &Value) -> Result<&str, &'static str> {
    let text = value.as_str().ok_or("invalid CycloneDX string field")?;
    if text.len() > MAX_SELECTED_STRING_BYTES || text.contains('\0') {
        return Err("invalid or oversized CycloneDX string field");
    }
    Ok(text)
}

fn optional_string<'a>(obj: &'a Object, key: &str) -> Result<Option<&'a str>, &'static str> {
    obj.get(key).map(bounded_string).transpose()
}

fn valid_component_type(ty: &str, version_16: bool) -> bool {
    matches!(
        ty,
        "application"
            | "framework"
            | "library"
            | "container"
            | "platform"
            | "operating-system"
            | "device"
            | "device-driver"
            | "firmware"
            | "file"
            | "machine-learning-model"
            | "data"
    ) || (version_16 && ty == "cryptographic-asset")
}

/// Count explicitly listed component records, including the metadata subject
/// and nested component arrays, without interpreting dependency or pedigree
/// references as additional inventory. This is not a unique component count.
fn count_component(
    value: &Value,
    version_16: bool,
    depth: usize,
    count: &mut usize,
) -> Result<(), &'static str> {
    if depth > MAX_COMPONENT_DEPTH || *count >= MAX_COMPONENTS {
        return Err("CycloneDX component count or nesting limit exceeded");
    }
    let obj = object(value)?;
    let ty = optional_string(obj, "type")?.ok_or("CycloneDX component requires a type")?;
    let name = optional_string(obj, "name")?.ok_or("CycloneDX component requires a name")?;
    if !valid_component_type(ty, version_16) || name.trim().is_empty() {
        return Err("invalid CycloneDX component type or name");
    }
    *count += 1;
    if let Some(children) = array_field(obj, "components")? {
        count_components(children, version_16, depth + 1, count)?;
    }
    Ok(())
}

fn count_components(
    children: &[Value],
    version_16: bool,
    depth: usize,
    count: &mut usize,
) -> Result<(), &'static str> {
    if children.len() > MAX_COMPONENTS - *count {
        return Err("CycloneDX component count limit exceeded");
    }
    for child in children {
        count_component(child, version_16, depth, count)?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Unknown,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

fn level(value: &Value) -> Result<Level, &'static str> {
    // Recognized explicit labels only; never derive a label from a numeric
    // score or vector. CycloneDX supports none/unknown, but Summary has no
    // separate none category, so neither counts as a known severity band.
    match bounded_string(value)? {
        "none" | "unknown" => Ok(Level::Unknown),
        "info" => Ok(Level::Info),
        "low" => Ok(Level::Low),
        "medium" => Ok(Level::Medium),
        "high" => Ok(Level::High),
        "critical" => Ok(Level::Critical),
        _ => Err("invalid CycloneDX rating severity"),
    }
}

fn rating_level(obj: &Object, total: &mut usize) -> Result<Level, &'static str> {
    let Some(ratings) = array_field(obj, "ratings")? else {
        return Ok(Level::Unknown);
    };
    if ratings.len() > MAX_RATINGS_PER_RECORD || ratings.len() > MAX_RATINGS_TOTAL - *total {
        return Err("CycloneDX rating count limit exceeded");
    }
    *total += ratings.len();
    let mut maximum = Level::Unknown;
    for rating in ratings {
        let rating = object(rating)?;
        if rating.get("score").is_some_and(|score| !score.is_number()) {
            return Err("invalid CycloneDX rating score shape");
        }
        if let Some(severity) = rating.get("severity") {
            // Different suppliers may disagree. Count the record once in
            // the highest supplied explicit band, order-independently;
            // unknown, none and missing labels cannot downgrade it.
            maximum = maximum.max(level(severity)?);
        }
    }
    Ok(maximum)
}

fn canonical_cve(value: &str) -> bool {
    let Some((year, serial)) = value.strip_prefix("CVE-").and_then(|v| v.split_once('-')) else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=19).contains(&serial.len())
        && serial.bytes().all(|b| b.is_ascii_digit())
}

fn summarize_vulnerability(
    value: &Value,
    summary: &mut Summary,
    total_ratings: &mut usize,
) -> Result<(), &'static str> {
    let obj = object(value)?;
    if let Some(id) = optional_string(obj, "id")? {
        // Explicit canonical ID only: do not infer CVE tokens from descriptions,
        // aliases, references, component names, or arbitrary other fields.
        if canonical_cve(id) {
            if summary.cves.len() >= MAX_CVES && !summary.cves.contains(id) {
                return Err("CycloneDX distinct CVE limit exceeded");
            }
            summary.cves.insert(id.to_owned());
        }
    }
    match rating_level(obj, total_ratings)? {
        Level::Unknown => summary.unknown += 1,
        Level::Info => summary.info += 1,
        Level::Low => summary.low += 1,
        Level::Medium => summary.medium += 1,
        Level::High => summary.high += 1,
        Level::Critical => summary.critical += 1,
    }
    summary.records += 1;
    Ok(())
}

/// Summarize selected fields of a supplied BOM with exact supported version.
/// A missing vulnerability array has result_sections=0, an explicitly empty
/// array has result_sections=1 and records=0. Neither establishes that the
/// components were actually assessed or that any component is secure.
pub fn parse(value: &Value) -> Result<Summary, &'static str> {
    let root = object(value)?;
    if optional_string(root, "bomFormat")? != Some("CycloneDX") {
        return Err("expected CycloneDX bomFormat");
    }
    let version_16 = match optional_string(root, "specVersion")? {
        Some("1.5") => false,
        Some("1.6") => true,
        _ => return Err("only CycloneDX JSON 1.5 and 1.6 are supported"),
    };
    if root
        .get("version")
        .is_some_and(|v| v.as_u64().is_none_or(|n| n == 0))
    {
        return Err("invalid CycloneDX document version");
    }
    // Optional source identifiers may never cause a lookup or be copied to
    // the result. Only the consumed structural subset is validated.
    let _ = optional_string(root, "$schema")?;
    let _ = optional_string(root, "serialNumber")?;

    let mut summary = Summary::default();
    if let Some(metadata) = root.get("metadata") {
        let metadata = object(metadata)?;
        if let Some(component) = metadata.get("component") {
            count_component(component, version_16, 1, &mut summary.components)?;
        }
    }
    if let Some(components) = array_field(root, "components")? {
        count_components(components, version_16, 1, &mut summary.components)?;
    }
    if let Some(vulnerabilities) = array_field(root, "vulnerabilities")? {
        if vulnerabilities.len() > MAX_RECORDS {
            return Err("CycloneDX vulnerability record count limit exceeded");
        }
        summary.result_sections = 1;
        let mut total_ratings = 0;
        for vulnerability in vulnerabilities {
            summarize_vulnerability(vulnerability, &mut summary, &mut total_ratings)?;
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bom(version: &str) -> Value {
        json!({"bomFormat":"CycloneDX","specVersion":version})
    }

    #[test]
    fn component_inventory_does_not_imply_vulnerability_coverage() {
        let mut root = bom("1.5");
        root["metadata"] = json!({"component":{"type":"application","name":"private-subject",
            "components":[{"type":"library","name":"child"}]}});
        root["components"] = json!([{"type":"library","name":"private-library",
            "components":[{"type":"file","name":"local-path","components":[{"type":"data","name":"private-data"}]}]}]);
        root["dependencies"] = json!([{"ref":"not-a-component","dependsOn":["other"]}]);
        let summary = parse(&root).unwrap();
        assert_eq!(summary.components, 5);
        assert_eq!(summary.records, 0);
        assert_eq!(summary.result_sections, 0);
        root["vulnerabilities"] = json!([]);
        let supplied_empty = parse(&root).unwrap();
        assert_eq!(supplied_empty.components, 5);
        assert_eq!(supplied_empty.records, 0);
        assert_eq!(supplied_empty.result_sections, 1);
    }

    #[test]
    fn exact_cves_and_maximum_explicit_rating_only() {
        let mut root = bom("1.6");
        root["vulnerabilities"] = json!([
            {"id":"CVE-2026-1234","ratings":[{"severity":"low"},{"severity":"critical"},{"severity":"unknown"}]},
            {"id":"CVE-2026-1234","ratings":[{"severity":"high"},{"severity":"none"}]},
            {"id":"GHSA-xyz","ratings":[{"severity":"medium"}],"description":"CVE-2026-2222"},
            {"id":"CVE-2026-1234 unrelated","ratings":[{"severity":"low"}]},
            {"id":"cve-2026-4321","ratings":[{"severity":"info"}]},
            {"id":"CVE-2026-0001","ratings":[{"score":9.9}]},
            {"ratings":[{"severity":"none"},{"severity":"unknown"}]},
            {},
            {"id":"CVE-2026-999","ratings":[]}
        ]);
        let summary = parse(&root).unwrap();
        assert_eq!(
            (
                summary.records,
                summary.critical,
                summary.high,
                summary.medium,
                summary.low,
                summary.info,
                summary.unknown
            ),
            (9, 1, 1, 1, 1, 1, 4)
        );
        assert_eq!(
            summary.cves.iter().map(String::as_str).collect::<Vec<_>>(),
            ["CVE-2026-0001", "CVE-2026-1234"]
        );
        assert_eq!(summary.result_sections, 1);
        let debug = format!("{summary:?}");
        for skipped in [
            "GHSA-xyz",
            "CVE-2026-2222",
            "private",
            "cve-2026-4321",
            "unrelated",
        ] {
            assert!(!debug.contains(skipped));
        }
        // Reverse ratings and vulnerability order; severity totals and IDs
        // are invariant even when source ratings conflict.
        let vulnerabilities = root["vulnerabilities"].as_array_mut().unwrap();
        vulnerabilities.reverse();
        for row in vulnerabilities {
            if let Some(ratings) = row.get_mut("ratings").and_then(Value::as_array_mut) {
                ratings.reverse();
            }
        }
        assert_eq!(summary, parse(&root).unwrap());
    }

    #[test]
    fn validates_version_and_consumed_shapes() {
        for value in [
            json!({}),
            json!([]),
            json!({"bomFormat":"Other","specVersion":"1.5"}),
            json!({"bomFormat":"CycloneDX","specVersion":1.6}),
            bom("1.7"),
            bom("1.4"),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":0}),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","metadata":null}),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","components":{}}),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library"}]}),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"x","components":null}]}),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":null}),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[null]}),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[{"id":123}]}),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[{"ratings":{}}]}),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[{"ratings":[{"severity":"HIGH"}]}]}),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[{"ratings":[{"severity":null}]}]}),
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[{"ratings":[{"score":"9"}]}]}),
        ] {
            assert!(parse(&value).is_err());
        }
        let mut crypto = bom("1.5");
        crypto["components"] = json!([{"type":"cryptographic-asset","name":"test-asset"}]);
        assert!(parse(&crypto).is_err());
        crypto["specVersion"] = json!("1.6");
        assert_eq!(parse(&crypto).unwrap().components, 1);
    }

    #[test]
    fn limits_fail_closed_instead_of_truncating_outputs() {
        let mut root = bom("1.6");
        let mut deep = json!({"type":"library","name":"leaf"});
        for _ in 0..MAX_COMPONENT_DEPTH {
            deep = json!({"type":"library","name":"parent","components":[deep]});
        }
        root["components"] = json!([deep]);
        assert!(parse(&root).is_err());
        root["components"] = Value::Array(vec![Value::Null; MAX_COMPONENTS + 1]);
        assert!(parse(&root).is_err());
        root.as_object_mut().unwrap().remove("components");
        root["vulnerabilities"] = Value::Array(vec![Value::Null; MAX_RECORDS + 1]);
        assert!(parse(&root).is_err());
        root["vulnerabilities"] = json!([{"ratings":vec![json!({}); MAX_RATINGS_PER_RECORD+1]}]);
        assert!(parse(&root).is_err());
        root["vulnerabilities"] = Value::Array(
            (0..=MAX_CVES)
                .map(|i| json!({"id":format!("CVE-2026-{i:04}")}))
                .collect(),
        );
        assert!(parse(&root).is_err());
    }
}
