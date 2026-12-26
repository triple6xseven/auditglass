//! Normalize an explicitly supplied v1 Audit Plan export. A matching digest
//! proves consistency with its supplied result JSON, not authenticity, source
//! evidence identity, or factual accuracy. Only a fixed profile, seven step
//! IDs/statuses, counts and result digests are retained. The stored projection
//! deliberately cannot re-verify those digests without the original export.
//! Callers importing JSON must reject duplicate object keys before producing
//! a `Value`, since a `Value` cannot preserve them.

use crate::{assets, catalog, plan::Profile, scope};
use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io};

const ORDER: [&str; 7] = [
    "headers",
    "browser",
    "indicators",
    "advisories",
    "sql-source",
    "cve-references",
    "assets",
];
const STATUSES: [&str; 5] = ["completed", "missing", "failed", "excluded", "cancelled"];
const MAX_TEXT: usize = 1024;
const MAX_SQL_OBSERVATIONS: usize = 4096;
const MAX_CVE_SELECTION: usize = 256;
const MAX_REFERENCE_ROWS: usize = 150_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanSnapshot {
    pub profile: String,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    pub id: String,
    pub status: String,
    pub observations: usize,
    pub digest: Option<String>,
}

fn object<'a>(value: &'a Value, fields: &[&str]) -> Result<&'a Map<String, Value>, &'static str> {
    let map = value.as_object().ok_or("expected a plan object")?;
    if map.len() != fields.len() || fields.iter().any(|key| !map.contains_key(*key)) {
        return Err("invalid plan object fields");
    }
    Ok(map)
}

fn list(value: &Value, max: usize) -> Result<&[Value], &'static str> {
    let values = value.as_array().ok_or("expected a plan array")?;
    if values.len() > max {
        return Err("plan array exceeds its limit");
    }
    Ok(values)
}

fn count(value: &Value, max: usize) -> Result<usize, &'static str> {
    value
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| *n <= max)
        .ok_or("invalid plan count")
}

fn text(value: &Value, max: usize) -> Result<&str, &'static str> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= max)
        .ok_or("invalid plan string")
}

fn digest(value: &Value) -> Result<String, &'static str> {
    let value = text(value, 64)?;
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("invalid plan result digest");
    }
    Ok(value.to_owned())
}

fn profile(value: &Value) -> Result<Profile, &'static str> {
    let name = text(value, 9)?;
    Profile::ALL
        .into_iter()
        .find(|p| p.name() == name)
        .ok_or("unknown plan profile")
}

fn max_observations(id: &str) -> usize {
    match id {
        "headers" => catalog::RULES.len(),
        "browser" => 6,
        "advisories" => 1,
        // Every distinct indicator has at least one source byte.
        "indicators" => scope::MAX_ARTIFACT_BYTES,
        "sql-source" => MAX_SQL_OBSERVATIONS,
        "cve-references" => MAX_CVE_SELECTION,
        "assets" => assets::MAX_OBSERVATIONS,
        _ => 0,
    }
}

fn parse_step(
    profile: Profile,
    id: &str,
    raw_id: &Value,
    raw_status: &Value,
    raw_count: &Value,
    raw_digest: &Value,
) -> Result<Step, &'static str> {
    if raw_id.as_str() != Some(id) {
        return Err("unknown, duplicate or out-of-order plan step");
    }
    let status = text(raw_status, 9)?;
    if !STATUSES.contains(&status) || profile.includes(id) == (status == "excluded") {
        return Err("invalid plan step status for profile");
    }
    let observations = count(raw_count, max_observations(id))?;
    let result_digest = if status == "completed" {
        // A successful advisory pass always emits its summary, and reference
        // correlation requires at least one explicitly selected ID.
        if observations == 0 && matches!(id, "advisories" | "cve-references") {
            return Err("missing required plan observation");
        }
        Some(digest(raw_digest)?)
    } else {
        if observations != 0 || !raw_digest.is_null() {
            return Err("unassessed step has observations or digest");
        }
        None
    };
    Ok(Step {
        id: id.into(),
        status: status.into(),
        observations,
        digest: result_digest,
    })
}

// Cancelling any callback latches cancellation for the remaining selected
// steps. Exclusions can occur anywhere and must stay excluded.
fn totals(steps: &[Step]) -> Result<[usize; 5], &'static str> {
    let mut totals = [0; 5];
    let mut cancelled = false;
    for step in steps {
        let index = STATUSES
            .iter()
            .position(|status| *status == step.status)
            .ok_or("invalid plan step status")?;
        if cancelled && !matches!(step.status.as_str(), "cancelled" | "excluded") {
            return Err("invalid plan cancellation order");
        }
        cancelled |= step.status == "cancelled";
        totals[index] += 1;
    }
    Ok(totals)
}

// Match the producer's compact key-sorted JSON without cloning evidence or
// building another serialized evidence buffer. Exact evidence fields, array
// cardinalities, and bounded strings below keep serialization bounded too.
struct Canonical<'a>(&'a Value);
impl Serialize for Canonical<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Object(map) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
                let mut output = serializer.serialize_map(Some(entries.len()))?;
                for (key, value) in entries {
                    output.serialize_entry(key, &Canonical(value))?;
                }
                output.end()
            }
            Value::Array(values) => serializer.collect_seq(values.iter().map(Canonical)),
            value => value.serialize(serializer),
        }
    }
}

struct HashWriter(Sha256);
impl io::Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn result_digest(value: &Value) -> Result<String, &'static str> {
    let mut writer = HashWriter(Sha256::new());
    serde_json::to_writer(&mut writer, &Canonical(value))
        .map_err(|_| "cannot encode plan result digest")?;
    Ok(format!("{:x}", writer.0.finalize()))
}

fn findings_count(id: &str, value: &Value) -> Result<usize, &'static str> {
    let map = object(value, &["schema", "findings"])?;
    let entries = list(&map["findings"], max_observations(id))?;
    let expected_source = match id {
        "headers" => "response-headers",
        "browser" => "browser-inventory",
        "advisories" => "local-advisory",
        _ => return Err("invalid finding source"),
    };
    let mut seen = BTreeSet::new();
    for entry in entries {
        let row = object(entry, &["id", "severity", "title", "detail"])?;
        let rule_id = text(&row["id"], 96)?;
        if !catalog::lookup(rule_id).is_some_and(|rule| rule.source == expected_source)
            || !seen.insert(rule_id)
            || !matches!(
                row["severity"].as_str(),
                Some("info" | "low" | "medium" | "high")
            )
        {
            return Err("invalid or duplicate plan finding");
        }
        // Externally supplied display text is neither trusted nor retained.
        text(&row["title"], MAX_TEXT)?;
        text(&row["detail"], MAX_TEXT)?;
    }
    Ok(entries.len())
}

fn sql_count(value: &Value) -> Result<usize, &'static str> {
    let map = object(
        value,
        &[
            "schema",
            "observations",
            "inspected_calls",
            "parse_complete",
        ],
    )?;
    let entries = list(&map["observations"], MAX_SQL_OBSERVATIONS)?;
    if map["parse_complete"].as_bool() != Some(true)
        || count(&map["inspected_calls"], MAX_SQL_OBSERVATIONS)? != entries.len()
    {
        return Err("invalid or incomplete SQL review in plan");
    }
    for entry in entries {
        let row = object(entry, &["line", "column", "kind", "severity", "summary"])?;
        if count(&row["line"], scope::MAX_ARTIFACT_BYTES)? == 0
            || count(&row["column"], scope::MAX_ARTIFACT_BYTES)? == 0
        {
            return Err("invalid SQL observation position");
        }
        let severity = match row["kind"].as_str() {
            Some("dynamic-sql-construction") => "medium",
            Some("literal-bound-parameters" | "literal-query" | "unresolved-query") => "info",
            _ => return Err("unknown SQL observation kind"),
        };
        if row["severity"].as_str() != Some(severity) {
            return Err("invalid SQL observation severity");
        }
        text(&row["summary"], MAX_TEXT)?;
    }
    Ok(entries.len())
}

fn canonical_cve(value: &str) -> bool {
    value
        .strip_prefix("CVE-")
        .and_then(|s| s.split_once('-'))
        .is_some_and(|(year, serial)| {
            year.len() == 4
                && year.bytes().all(|b| b.is_ascii_digit())
                && (4..=19).contains(&serial.len())
                && serial.bytes().all(|b| b.is_ascii_digit())
        })
}

fn valid_date(value: &str) -> bool {
    // Validate shape before slicing; year/month/day are then ASCII digits.
    let b = value.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || b.iter()
            .enumerate()
            .any(|(i, b)| i != 4 && i != 7 && !b.is_ascii_digit())
    {
        return false;
    }
    let (year, month, day) = (
        value[..4].parse::<u32>().unwrap_or(0),
        value[5..7].parse::<u32>().unwrap_or(0),
        value[8..].parse::<u32>().unwrap_or(0),
    );
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    year > 0 && (1..=max_day).contains(&day)
}

fn cve_count(value: &Value) -> Result<usize, &'static str> {
    let map = object(value, &["schema", "rows", "matches"])?;
    let rows = count(&map["rows"], MAX_REFERENCE_ROWS)?;
    let matches = list(&map["matches"], MAX_CVE_SELECTION)?;
    let mut previous: Option<&str> = None;
    for entry in matches {
        let row = object(
            entry,
            &["cve", "references", "verified_marked", "last_published"],
        )?;
        let cve = text(&row["cve"], 28)?;
        if !canonical_cve(cve) || previous.is_some_and(|p| p >= cve) {
            return Err("invalid, duplicate or unordered CVE reference");
        }
        previous = Some(cve);
        let references = count(&row["references"], rows)?;
        count(&row["verified_marked"], references)?;
        if !row["last_published"].is_null()
            && (references == 0 || !valid_date(text(&row["last_published"], 10)?))
        {
            return Err("invalid plan reference date");
        }
    }
    Ok(matches.len())
}

fn assets_count(value: &Value, case_id: &str) -> Result<usize, &'static str> {
    let map = object(
        value,
        &[
            "schema",
            "case_id",
            "assets",
            "services",
            "ports",
            "transports",
        ],
    )?;
    if map["case_id"].as_str() != Some(case_id) {
        return Err("plan asset summary case differs");
    }
    let services = count(&map["services"], assets::MAX_OBSERVATIONS)?;
    for (field, limit) in [
        ("assets", services),
        ("ports", services),
        ("transports", services.min(2)),
    ] {
        let n = count(&map[field], limit)?;
        if (n == 0) != (services == 0) {
            return Err("inconsistent plan asset summary");
        }
    }
    Ok(services)
}

fn evidence_count(id: &str, evidence: &Value, case_id: &str) -> Result<usize, &'static str> {
    if evidence.get("schema").and_then(Value::as_u64) != Some(1) {
        return Err("unsupported plan evidence schema");
    }
    match id {
        "headers" | "browser" | "advisories" => findings_count(id, evidence),
        "indicators" => {
            let map = object(evidence, &["schema", "unique_indicators"])?;
            count(&map["unique_indicators"], scope::MAX_ARTIFACT_BYTES)
        }
        "sql-source" => sql_count(evidence),
        "cve-references" => cve_count(evidence),
        "assets" => assets_count(evidence, case_id),
        _ => Err("unknown plan step ID"),
    }
}

/// Import an exported v1 plan, binding it to the explicitly selected case.
/// Validate each result's structural shape, observation count and digest;
/// disregard imported titles/details, and make no authenticity claim.
pub fn from_plan(value: &Value, case_id: &str) -> Result<PlanSnapshot, &'static str> {
    scope::validate_case_id(case_id)?;
    let map = object(
        value,
        &[
            "schema",
            "case_id",
            "profile",
            "steps",
            "completed",
            "missing",
            "failed",
            "excluded",
            "cancelled",
        ],
    )?;
    if map["schema"].as_u64() != Some(1) || map["case_id"].as_str() != Some(case_id) {
        return Err("unsupported plan schema or different case");
    }
    let profile = profile(&map["profile"])?;
    let entries = list(&map["steps"], ORDER.len())?;
    if entries.len() != ORDER.len() {
        return Err("plan must contain exactly seven steps");
    }
    let mut steps = Vec::with_capacity(ORDER.len());
    for (id, value) in ORDER.into_iter().zip(entries) {
        let row = object(
            value,
            &[
                "id",
                "title",
                "status",
                "observation_count",
                "detail",
                "evidence",
                "result_sha256",
            ],
        )?;
        text(&row["title"], MAX_TEXT)?;
        text(&row["detail"], MAX_TEXT)?;
        let step = parse_step(
            profile,
            id,
            &row["id"],
            &row["status"],
            &row["observation_count"],
            &row["result_sha256"],
        )?;
        let evidence = &row["evidence"];
        if let Some(expected) = &step.digest {
            if evidence_count(id, evidence, case_id)? != step.observations {
                return Err("plan evidence count differs");
            }
            if result_digest(evidence)? != *expected {
                return Err("plan result digest differs");
            }
        } else if !evidence.is_null() {
            return Err("unassessed plan step has evidence");
        }
        steps.push(step);
    }
    for (status, total) in STATUSES.into_iter().zip(totals(&steps)?) {
        if count(&map[status], ORDER.len())? != total {
            return Err("plan status totals differ");
        }
    }
    Ok(PlanSnapshot {
        profile: profile.name().into(),
        steps,
    })
}

/// Import a normalized stored projection. Digest strings must be canonical
/// and status/count/order constraints still hold, but the discarded evidence
/// is not present to recompute result digests. This is not equivalent to
/// `from_plan`'s consistency validation and is not an authenticity check.
pub fn from_snapshot(value: &Value) -> Result<PlanSnapshot, &'static str> {
    let map = object(value, &["profile", "steps"])?;
    let profile = profile(&map["profile"])?;
    let entries = list(&map["steps"], ORDER.len())?;
    if entries.len() != ORDER.len() {
        return Err("plan must contain exactly seven steps");
    }
    let mut steps = Vec::with_capacity(ORDER.len());
    for (id, value) in ORDER.into_iter().zip(entries) {
        let row = object(value, &["id", "status", "observations", "digest"])?;
        steps.push(parse_step(
            profile,
            id,
            &row["id"],
            &row["status"],
            &row["observations"],
            &row["digest"],
        )?);
    }
    totals(&steps)?;
    Ok(PlanSnapshot {
        profile: profile.name().into(),
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{self, Evidence, EvidenceInput};
    use serde_json::json;

    const CASE: &str = "case-A";
    const BROWSER: &str = r#"{"secure_context":true,"mixed_content_count":0,"third_party_script_count":0,"insecure_form_count":0,"password_form_count":0,"uses_third_party_cookies":false}"#;

    fn complete_plan() -> Value {
        let cves = vec!["CVE-2026-1234".to_owned(), "CVE-2026-4321".to_owned()];
        let report = plan::run(CASE, Profile::Full, Evidence {
            headers: EvidenceInput::Text("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: private-cookie=private-value\r\n\r\n"),
            browser: EvidenceInput::Text(BROWSER),
            indicators: EvidenceInput::Text("private.example\nPRIVATE.example.\n192.0.2.1"),
            advisories: EvidenceInput::Text(r#"{"components":[],"advisories":[]}"#),
            source: EvidenceInput::Text("receiver.execute(f'PRIVATE_QUERY {secret_value}')"),
            metadata: EvidenceInput::Text("id,codes,date_published,verified\n1,CVE-2026-1234,2024-02-29,1\n"),
            assets: EvidenceInput::Text(r#"{"schema":1,"case_id":"case-A","observations":[{"asset":"private-asset","port":443,"transport":"tcp","product":"private-product","version":"1","observed_at":100}]}"#),
            cves: &cves,
        }).unwrap();
        serde_json::to_value(report).unwrap()
    }

    fn rehash(report: &mut Value, i: usize) {
        let evidence = &report["steps"][i]["evidence"];
        let digest = result_digest(evidence).unwrap();
        report["steps"][i]["result_sha256"] = json!(digest);
    }

    #[test]
    fn projects_all_seven_actual_outputs_and_discards_display_text() {
        let mut report = complete_plan();
        report["steps"][0]["title"] = json!("UNTRUSTED_TITLE");
        report["steps"][1]["detail"] = json!("UNTRUSTED_DETAIL");
        let result = from_plan(&report, CASE).unwrap();
        assert_eq!(result.profile, "full");
        assert_eq!(
            result
                .steps
                .iter()
                .map(|s| s.status.as_str())
                .collect::<Vec<_>>(),
            vec!["completed"; 7]
        );
        assert_eq!(result.steps[1].observations, 0);
        assert_eq!(result.steps[2].observations, 2);
        assert_eq!(result.steps[3].observations, 1);
        assert_eq!(result.steps[4].observations, 1);
        assert_eq!(result.steps[5].observations, 2);
        assert_eq!(result.steps[6].observations, 1);
        let normalized = serde_json::to_value(&result).unwrap();
        assert_eq!(from_snapshot(&normalized).unwrap(), result);
        let encoded = normalized.to_string();
        for discarded in [
            "UNTRUSTED",
            "private",
            "192.0.2.1",
            "PRIVATE_QUERY",
            "CVE-",
            "evidence",
            "title",
            "detail",
            "case-A",
        ] {
            assert!(!encoded.contains(discarded));
        }
    }

    #[test]
    fn rejects_tampering_even_with_matching_recomputed_digest_for_invalid_shape() {
        let base = complete_plan();
        let mut wrong_digest = base.clone();
        wrong_digest["steps"][2]["evidence"]["unique_indicators"] = json!(3);
        wrong_digest["steps"][2]["observation_count"] = json!(3);
        assert_eq!(
            from_plan(&wrong_digest, CASE),
            Err("plan result digest differs")
        );
        let mut wrong_count = base.clone();
        wrong_count["steps"][2]["observation_count"] = json!(3);
        assert_eq!(
            from_plan(&wrong_count, CASE),
            Err("plan evidence count differs")
        );
        let mut wrong_shape = base.clone();
        wrong_shape["steps"][2]["evidence"]["PRIVATE_FIELD"] = json!("PRIVATE_VALUE");
        rehash(&mut wrong_shape, 2);
        assert_eq!(
            from_plan(&wrong_shape, CASE),
            Err("invalid plan object fields")
        );
        let mut wrong_case = base.clone();
        wrong_case["steps"][6]["evidence"]["case_id"] = json!("case-B");
        rehash(&mut wrong_case, 6);
        assert!(from_plan(&wrong_case, CASE).is_err());
        assert!(from_plan(&base, "case-B").is_err());
        assert!(from_plan(&base, "bad/case").is_err());
        let mut wrong_totals = base.clone();
        wrong_totals["completed"] = json!(6);
        assert!(from_plan(&wrong_totals, CASE).is_err());
        let mut wrong_id = base.clone();
        wrong_id["steps"][0]["id"] = json!("browser");
        assert!(from_plan(&wrong_id, CASE).is_err());
        let mut wrong_profile = base.clone();
        wrong_profile["profile"] = json!("web");
        assert!(from_plan(&wrong_profile, CASE).is_err());
        let mut uppercase = base;
        uppercase["steps"][0]["result_sha256"] = json!("A".repeat(64));
        assert!(from_plan(&uppercase, CASE).is_err());
    }

    #[test]
    fn profiles_cancellation_and_unassessed_are_preserved_not_reinterpreted() {
        for profile in Profile::ALL {
            for stop_after in 1..=7 {
                let mut seen = 0;
                let report =
                    plan::run_with_progress(CASE, profile, Evidence::default(), &mut |_| {
                        seen += 1;
                        seen < stop_after
                    })
                    .unwrap();
                let raw = serde_json::to_value(report).unwrap();
                let result = from_plan(&raw, CASE).unwrap();
                assert_eq!(result.steps.len(), 7);
                assert!(
                    result.steps.iter().all(|s| s.status != "completed"
                        && s.observations == 0
                        && s.digest.is_none())
                );
                assert_eq!(
                    from_snapshot(&serde_json::to_value(&result).unwrap()).unwrap(),
                    result
                );
            }
        }
        let report =
            plan::run_with_progress(CASE, Profile::Full, Evidence::default(), &mut |_| false)
                .unwrap();
        let raw = serde_json::to_value(report).unwrap();
        let mut normalized = serde_json::to_value(from_plan(&raw, CASE).unwrap()).unwrap();
        normalized["steps"][2]["status"] = json!("missing");
        assert_eq!(
            from_snapshot(&normalized),
            Err("invalid plan cancellation order")
        );
    }

    #[test]
    fn normalized_import_verifies_only_invariants_not_discarded_evidence() {
        let result = from_plan(&complete_plan(), CASE).unwrap();
        let mut normalized = serde_json::to_value(&result).unwrap();
        normalized["steps"][0]["digest"] = json!("0".repeat(64));
        assert_ne!(from_snapshot(&normalized).unwrap(), result);
        let mut too_many = normalized.clone();
        too_many["steps"][4]["observations"] = json!(MAX_SQL_OBSERVATIONS + 1);
        assert!(from_snapshot(&too_many).is_err());
        let mut missing = normalized.clone();
        missing["steps"][0]["status"] = json!("missing");
        assert!(from_snapshot(&missing).is_err());
        let mut unknown_field = normalized.clone();
        unknown_field["PRIVATE_FIELD"] = json!("PRIVATE_DATA");
        assert_eq!(
            from_snapshot(&unknown_field),
            Err("invalid plan object fields")
        );
        let mut bad_order = normalized.clone();
        bad_order["steps"].as_array_mut().unwrap().swap(0, 1);
        assert!(from_snapshot(&bad_order).is_err());
        normalized["steps"][0]["observations"] = json!(-1);
        assert!(from_snapshot(&normalized).is_err());
    }
}
