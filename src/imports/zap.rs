//! Offline aggregate importer for OWASP ZAP's Traditional JSON Report.
//!
//! Supported shape: a JSON object with a `site` array, where each site is
//! an object with an `alerts` array of alert objects. This corresponds to
//! the documented Traditional JSON template:
//! https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/
//!
//! ZAP's numeric risk levels are 0 informational, 1 low, 2 medium, 3 high:
//! https://www.zaproxy.org/docs/api/
//! Confidence is independent, and neither confidence nor free-form risk
//! descriptions are used for classification. Each alert object counts once,
//! even if the source reports multiple or no instances. These are counts of
//! supplied report records, not validated findings or an assessment of live
//! systems.
//!
//! No request, response, attack, evidence, instance data, URLs, source
//! identifiers, arbitrary strings or external service are examined or emitted.
//! The traditional schema has no stable structured CVE field; CVE and software
//! component counts therefore remain empty/zero.

use super::Summary;
use serde_json::Value;

const MAX_SITES: usize = 20_000;
const MAX_ALERTS: usize = 100_000;

/// Accept the documented string risk codes and equivalent JSON integers.
/// Missing, malformed, unsupported and future risk codes remain unknown.
/// In particular, 4 is not a critical ZAP risk code.
fn risk_code(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::String(code) => match code.as_str() {
            "0" => Some(0),
            "1" => Some(1),
            "2" => Some(2),
            "3" => Some(3),
            _ => None,
        },
        Value::Number(number) => match number.as_u64() {
            Some(code @ 0..=3) => Some(code),
            _ => None,
        },
        _ => None,
    }
}

/// Summarize an already byte-bounded, caller-supplied JSON value. Limit
/// traversal to the supported arrays; reject excessive aggregate cardinality
/// or malformed record structure without returning a partial result. Other
/// template sections and alert fields are intentionally not traversed.
pub fn parse(value: &Value) -> Result<Summary, &'static str> {
    let root = value
        .as_object()
        .ok_or("ZAP report must be a JSON object")?;
    let sites = root
        .get("site")
        .and_then(Value::as_array)
        .ok_or("ZAP traditional report requires a site array")?;
    if sites.len() > MAX_SITES {
        return Err("ZAP report site limit exceeded");
    }

    let mut summary = Summary::default();
    for site in sites {
        let alerts = site
            .as_object()
            .and_then(|site| site.get("alerts"))
            .and_then(Value::as_array)
            .ok_or("ZAP report site requires an alerts array")?;
        summary.result_sections += 1;
        if alerts.len() > MAX_ALERTS - summary.records {
            return Err("ZAP report alert record limit exceeded");
        }
        for alert in alerts {
            let alert = alert.as_object().ok_or("ZAP alert must be an object")?;
            summary.records += 1;
            match risk_code(alert.get("riskcode")) {
                Some(0) => summary.info += 1,
                Some(1) => summary.low += 1,
                Some(2) => summary.medium += 1,
                Some(3) => summary.high += 1,
                _ => summary.unknown += 1,
            }
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn risk_code_is_exact_and_confidence_does_not_change_risk() {
        let report = json!({
            "site": [
                {"alerts": [
                    {"riskcode":"0", "confidence":"3"},
                    {"riskcode":"1", "confidence":"4"},
                    {"riskcode":2, "confidence":"0"},
                    {"riskcode":"3", "riskdesc":"Low"},
                    {"riskcode":"4", "confidence":4},
                    {"riskcode":-1, "confidence":"1"}
                ]},
                {"alerts": [
                    {"riskdesc":"High", "confidence":"4"},
                    {"riskcode":null},
                    {"riskcode":true},
                    {"riskcode":"03"},
                    {"riskcode":" 3 "},
                    {"riskcode":3.0},
                    {"riskcode":"High"},
                    {"riskcode":0},
                    {"riskcode":1},
                    {"riskcode":"2"},
                    {"riskcode":3}
                ]}
            ]
        });
        let summary = parse(&report).unwrap();
        assert_eq!(summary.records, 17);
        assert_eq!(summary.result_sections, 2);
        assert_eq!(
            (summary.info, summary.low, summary.medium, summary.high),
            (2, 2, 2, 2)
        );
        assert_eq!(summary.critical, 0);
        assert_eq!(summary.unknown, 9);
    }

    #[test]
    fn counts_alert_records_only_and_does_not_collect_source_strings() {
        let report = json!({
            "@version":"synthetic",
            "insights":[{"riskcode":"3"}],
            "site":[
                {"@name":"sensitive-marker.example.invalid", "alerts":[
                    {"riskcode":"2", "count":"25000", "instances":[
                        {"uri":"https://example.invalid/sensitive-marker", "attack":"sample-sensitive-marker", "request":"sample", "response":"sample"},
                        {"evidence":"CVE-2025-1234"}
                    ], "reference":"CVE-2025-4321", "desc":"CVE-2025-1111", "cve":"CVE-2025-4444"}
                ]},
                {"alerts":[{"riskcode":"3", "instances":[], "count":"0"}]},
                {"alerts":[]}
            ]
        });
        let summary = parse(&report).unwrap();
        assert_eq!(summary.records, 2);
        assert_eq!(summary.result_sections, 3);
        assert_eq!(summary.medium, 1);
        assert_eq!(summary.high, 1);
        assert_eq!(summary.components, 0);
        assert!(summary.cves.is_empty());
    }

    #[test]
    fn distinguishes_empty_sections_from_absent_or_malformed_shape() {
        let zero = parse(&json!({"site":[]})).unwrap();
        assert_eq!((zero.records, zero.result_sections), (0, 0));
        let empty = parse(&json!({"site":[{"alerts":[]}]})).unwrap();
        assert_eq!((empty.records, empty.result_sections), (0, 1));
        for malformed in [
            json!(null),
            json!([]),
            json!({}),
            json!({"site":{}}),
            json!({"site":[null]}),
            json!({"site":[{}]}),
            json!({"site":[{"alerts":null}]}),
            json!({"site":[{"alerts":{}}]}),
            json!({"site":[{"alerts":[null]}]}),
            json!({"site":[{"alerts":[{"riskcode":"1"},"sensitive-marker"]}]}),
        ] {
            let error = parse(&malformed).expect_err("malformed report was accepted");
            assert!(!error.contains("sensitive-marker"));
        }
    }

    #[test]
    fn site_and_aggregate_alert_caps_are_inclusive() {
        let empty_site = json!({"alerts":[]});
        let accepted = parse(&json!({"site":vec![empty_site.clone();MAX_SITES]})).unwrap();
        assert_eq!(accepted.result_sections, MAX_SITES);
        assert!(parse(&json!({"site":vec![empty_site;MAX_SITES+1]})).is_err());

        let alert = json!({"riskcode":"0"});
        // A cap across sites, rather than a separate allowance for each.
        let first = vec![alert.clone(); MAX_ALERTS - 1];
        let at_limit = json!({"site":[{"alerts":first},{"alerts":[alert.clone()]}]});
        let summary = parse(&at_limit).unwrap();
        assert_eq!(summary.records, MAX_ALERTS);
        assert_eq!(summary.info, MAX_ALERTS);
        let mut over_limit = at_limit;
        over_limit["site"][1]["alerts"]
            .as_array_mut()
            .unwrap()
            .push(alert);
        assert!(parse(&over_limit).is_err());
    }
}
