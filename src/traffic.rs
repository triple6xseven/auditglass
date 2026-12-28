//! Offline review of an explicitly selected HTTP Archive (HAR).
//! Only fixed-vocabulary methods, numeric response status and timing survive.
//! URLs, bodies, header names/values, cookies, IPs and arbitrary HAR metadata
//! are never copied into the report. The optional contract uses opaque labels
//! chosen by the operator, not inferred routes or identities.
use crate::scope;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_HAR_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 4096;
pub const MAX_CONTRACT_ROWS: usize = 256;

#[derive(Deserialize)]
struct Har {
    log: Log,
}

#[derive(Deserialize)]
struct Log {
    version: String,
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    request: Request,
    response: Response,
    time: Option<f64>,
}

#[derive(Deserialize)]
struct Request {
    method: String,
}

#[derive(Deserialize)]
struct Response {
    status: u16,
}

#[derive(Debug, Serialize)]
pub struct TrafficRow {
    pub entry: usize,
    pub method: &'static str,
    pub status: Option<u16>,
    pub elapsed_ms: Option<f64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Contract {
    schema: u32,
    cases: Vec<Expected>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    operation: String,
    role: String,
    entry: Option<usize>,
    expected_status: u16,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Match,
    Mismatch,
    NotSupplied,
    StatusUnavailable,
}

#[derive(Debug, Serialize)]
pub struct ContractRow {
    pub operation: String,
    pub role: String,
    pub entry: Option<usize>,
    pub expected_status: u16,
    pub observed_status: Option<u16>,
    pub outcome: Outcome,
}

#[derive(Debug, Serialize)]
pub struct TrafficReport {
    pub schema: u32,
    pub case_id: String,
    pub entries: Vec<TrafficRow>,
    pub method_counts: BTreeMap<&'static str, usize>,
    pub status_counts: BTreeMap<u16, usize>,
    pub status_unavailable: usize,
    pub contract: Option<Vec<ContractRow>>,
    pub limitations: &'static str,
}

fn method_name(value: &str) -> &'static str {
    match value {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        "CONNECT" => "CONNECT",
        "TRACE" => "TRACE",
        _ => "OTHER",
    }
}

fn admit_status(value: u16) -> Result<Option<u16>, &'static str> {
    match value {
        0 => Ok(None),
        100..=599 => Ok(Some(value)),
        _ => Err("HAR contains an unsupported response status"),
    }
}

fn evaluate(input: &str, rows: &[TrafficRow]) -> Result<Vec<ContractRow>, &'static str> {
    scope::validate_text(input, scope::MAX_ARTIFACT_BYTES)?;
    let spec: Contract = serde_json::from_str(input).map_err(|_| "invalid status contract JSON")?;
    if spec.schema != 1 || spec.cases.len() > MAX_CONTRACT_ROWS || spec.cases.is_empty() {
        return Err("unsupported or empty status contract");
    }

    let mut identities = BTreeSet::new();
    let mut used_entries = BTreeSet::new();
    let mut results = Vec::with_capacity(spec.cases.len());
    for expected in spec.cases {
        scope::validate_case_id(&expected.operation)?;
        scope::validate_case_id(&expected.role)?;
        if !identities.insert((expected.operation.clone(), expected.role.clone())) {
            return Err("duplicate operation and role");
        }
        if !(100..=599).contains(&expected.expected_status) {
            return Err("invalid expected status");
        }
        let observed = match expected.entry {
            None => None,
            Some(entry) => {
                if entry == 0 || !used_entries.insert(entry) {
                    return Err("invalid or reused capture entry");
                }
                let row = rows.get(entry - 1).ok_or("capture entry is missing")?;
                row.status
            }
        };
        let outcome = match (expected.entry, observed) {
            (None, _) => Outcome::NotSupplied,
            (Some(_), None) => Outcome::StatusUnavailable,
            (Some(_), Some(status)) if status == expected.expected_status => Outcome::Match,
            (Some(_), Some(_)) => Outcome::Mismatch,
        };
        results.push(ContractRow {
            operation: expected.operation,
            role: expected.role,
            entry: expected.entry,
            expected_status: expected.expected_status,
            observed_status: observed,
            outcome,
        });
    }
    results.sort_by(|a, b| (&a.operation, &a.role).cmp(&(&b.operation, &b.role)));
    Ok(results)
}

/// Project a HAR into a bounded report. The original archive is untouched.
/// A status contract is a comparison of declared observations only; it does
/// not establish what identity produced them or whether access is authorized.
pub fn review(
    case_id: &str,
    har_text: &str,
    contract: Option<&str>,
) -> Result<TrafficReport, &'static str> {
    scope::validate_case_id(case_id)?;
    scope::validate_text(har_text, MAX_HAR_BYTES)?;
    let har: Har = serde_json::from_str(har_text).map_err(|_| "invalid HAR JSON")?;
    if !matches!(har.log.version.as_str(), "1.1" | "1.2") {
        return Err("unsupported HAR version");
    }
    if har.log.entries.len() > MAX_ENTRIES {
        return Err("HAR entry limit exceeded");
    }
    let mut entries = Vec::with_capacity(har.log.entries.len());
    let mut method_counts = BTreeMap::new();
    let mut status_counts = BTreeMap::new();
    let mut status_unavailable = 0;
    for (index, item) in har.log.entries.into_iter().enumerate() {
        let method = method_name(&item.request.method);
        let status = admit_status(item.response.status)?;
        *method_counts.entry(method).or_insert(0) += 1;
        if let Some(code) = status {
            *status_counts.entry(code).or_insert(0) += 1;
        } else {
            status_unavailable += 1;
        }
        entries.push(TrafficRow {
            entry: index + 1,
            method,
            status,
            elapsed_ms: item.time.filter(|time| time.is_finite() && *time >= 0.0),
        });
    }
    let contract = contract.map(|spec| evaluate(spec, &entries)).transpose()?;
    Ok(TrafficReport {
        schema: 1,
        case_id: case_id.to_owned(),
        entries,
        method_counts,
        status_counts,
        status_unavailable,
        contract,
        limitations: "Recorded metadata only; not proof of identity, authorization, vulnerability or remediation.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> String {
        json!({"log": {"version": "1.2", "entries": [
            {
                "request": {"method": "GET", "url": "https://private.invalid/secret-token",
                "headers": [{"name": "Authorization", "value": "secret-header"}],
                "cookies": [{"name": "secret-cookie"}]},
                "response": {"status": 200, "content": {"text": "secret-body"}},
                "time": 12.5
            },
            {"request": {"method": "GET"}, "response": {"status": 403}, "time": 3},
            {"request": {"method": "secret-method"}, "response": {"status": 0}, "time": -1},
            {"request": {"method": "HEAD"}, "response": {"status": 401}}
        ]}})
        .to_string()
    }

    #[test]
    fn projection_keeps_only_typed_metadata() {
        let r = review("case", &fixture(), None).unwrap();
        assert_eq!(r.entries.len(), 4);
        assert_eq!(r.method_counts["GET"], 2);
        assert_eq!(r.status_counts[&403], 1);
        assert_eq!(r.status_unavailable, 1);
        assert_eq!(r.entries[0].elapsed_ms, Some(12.5));
        assert_eq!(r.entries[2].method, "OTHER");
        assert_eq!(r.entries[2].status, None);
        assert_eq!(r.entries[2].elapsed_ms, None);
        let serialized = serde_json::to_string(&r).unwrap();
        for secret in ["secret-", "private.invalid", "Authorization", "cookies"] {
            assert!(!serialized.contains(secret));
        }
    }

    #[test]
    fn contract_distinguishes_all_four_outcomes() {
        let spec = json!({"schema":1,"cases":[
            {"operation":"read","role":"admin","entry":1,"expected_status":200},
            {"operation":"read","role":"guest","entry":2,"expected_status":401},
            {"operation":"read","role":"member","entry":3,"expected_status":200},
            {"operation":"read","role":"missing","entry":null,"expected_status":200}
        ]})
        .to_string();
        let r = review("case", &fixture(), Some(&spec)).unwrap();
        let rows = r.contract.unwrap();
        assert_eq!(rows[0].outcome, Outcome::Match);
        assert_eq!(rows[1].outcome, Outcome::Mismatch);
        assert_eq!(rows[2].outcome, Outcome::StatusUnavailable);
        assert_eq!(rows[3].outcome, Outcome::NotSupplied);
    }

    #[test]
    fn refuses_ambiguous_or_invalid_contracts() {
        for entry in [0, 5] {
            let spec = json!({"schema":1,"cases":[
                {"operation":"read","role":"guest","entry":entry,"expected_status":401}
            ]})
            .to_string();
            assert!(review("case", &fixture(), Some(&spec)).is_err());
        }
        let spec = json!({"schema":1,"cases":[
            {"operation":"read","role":"guest","entry":1,"expected_status":401},
            {"operation":"read","role":"admin","entry":1,"expected_status":200}
        ]})
        .to_string();
        assert!(review("case", &fixture(), Some(&spec)).is_err());
    }

    #[test]
    fn rejects_invalid_and_oversized_input_without_echo() {
        assert_eq!(
            review("case", "secret-value", None).unwrap_err(),
            "invalid HAR JSON"
        );
        assert!(review("case", &" ".repeat(MAX_HAR_BYTES + 1), None).is_err());
        let bad = fixture().replace("\"status\":200", "\"status\":700");
        assert!(review("case", &bad, None).is_err());
    }
}
