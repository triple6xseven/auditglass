//! Review a deliberately small, operator-supplied inventory for a single page.
//! Never imports a browser profile, opens a browser, or resolves an address.

use crate::{Finding, Severity};
use serde::Deserialize;

const MAX_INPUT_BYTES: usize = 16 * 1024;
const MAX_COUNT: u32 = 1_000_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    secure_context: bool,
    mixed_content_count: u32,
    third_party_script_count: u32,
    insecure_form_count: u32,
    password_form_count: u32,
    uses_third_party_cookies: CookieObservation,
}

// A field is still mandatory. null explicitly represents a measurement
// we did not perform; false is never synthesized for missing evidence.
#[derive(Deserialize)]
#[serde(untagged)]
enum CookieObservation {
    Known(bool),
    Unknown(()),
}

/// Analyze only aggregate observations. Empty results mean that none of
/// these checks triggered, not that the page or its infrastructure is secure.
pub fn analyze(input: &str) -> Result<Vec<Finding>, &'static str> {
    if input.len() > MAX_INPUT_BYTES {
        return Err("browser inventory exceeds 16 KiB");
    }
    // A derived struct may also deserialize a positional sequence. The
    // public format is an object so a reordered list cannot silently
    // reinterpret one counter as another.
    if !input.trim_start().starts_with('{') {
        return Err("expected a browser inventory JSON object");
    }

    // Never echo parse errors: serde can include attacker-supplied field
    // names or string contents in its diagnostics.
    let inventory: Inventory = serde_json::from_str(input)
        .map_err(|_| "expected only the six typed browser inventory fields")?;
    if [
        inventory.mixed_content_count,
        inventory.third_party_script_count,
        inventory.insecure_form_count,
        inventory.password_form_count,
    ]
    .into_iter()
    .any(|count| count > MAX_COUNT)
    {
        return Err("browser inventory count exceeds 1000000");
    }

    let mut findings = Vec::new();
    if !inventory.secure_context {
        findings.push(Finding {
            id: "browser.insecure-context",
            severity: Severity::Medium,
            title: "Page not reported as a secure context",
            detail: if inventory.password_form_count > 0 {
                format!(
                    "The inventory also lists {} password form(s). Verify the page context before accepting sensitive input; no form contents were inspected.",
                    inventory.password_form_count
                )
            } else {
                "Check the page and its embedding context. An insecure context alone does not establish a compromise.".into()
            },
        });
    }
    if inventory.mixed_content_count > 0 {
        findings.push(Finding {
            id: "browser.mixed-content",
            severity: Severity::Medium,
            title: "Mixed content reported",
            detail: format!(
                "{} mixed-content item(s) reported. Use HTTPS for embedded resources. This inventory does not say whether the browser loaded, upgraded, or blocked them.",
                inventory.mixed_content_count
            ),
        });
    }
    if inventory.insecure_form_count > 0 {
        findings.push(Finding {
            id: "browser.insecure-forms",
            severity: Severity::Medium,
            title: "Insecure form destinations reported",
            detail: format!(
                "{} form destination(s) marked insecure. Review their action and enforce HTTPS. The aggregate counts do not identify which forms accept passwords.",
                inventory.insecure_form_count
            ),
        });
    }
    if inventory.third_party_script_count > 0 {
        findings.push(Finding {
            id: "browser.third-party-scripts",
            severity: Severity::Info,
            title: "Cross-origin script references in inventory",
            detail: format!(
                "{} cross-origin script reference(s) reported. Review vendor ownership and necessity; a reference is not evidence of a loaded script or malicious behavior.",
                inventory.third_party_script_count
            ),
        });
    }
    if matches!(
        inventory.uses_third_party_cookies,
        CookieObservation::Known(true)
    ) {
        findings.push(Finding {
            id: "browser.third-party-cookies",
            severity: Severity::Info,
            title: "Third-party cookie use reported",
            detail: "Review privacy requirements and whether cross-site state is necessary. No cookie names or values were collected.".into(),
        });
    }

    if matches!(
        inventory.uses_third_party_cookies,
        CookieObservation::Unknown(())
    ) {
        findings.push(Finding {
            id: "browser.third-party-cookie-unknown",
            severity: Severity::Info,
            title: "Third-party cookie use not measured",
            detail: "The active-tab companion does not access cookie data. An unknown observation is not a negative result.".into(),
        });
    }

    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    const CLEAN: &str = r#"{"secure_context":true,"mixed_content_count":0,"third_party_script_count":0,"insecure_form_count":0,"password_form_count":0,"uses_third_party_cookies":false}"#;

    #[test]
    fn no_false_alarm_for_secure_password_forms() {
        let inventory = CLEAN.replace("\"password_form_count\":0", "\"password_form_count\":2");
        assert!(analyze(&inventory).unwrap().is_empty());
    }

    #[test]
    fn signals_have_distinct_ids_and_never_assume_correlated_forms() {
        let all = r#"{"secure_context":false,"mixed_content_count":2,"third_party_script_count":3,"insecure_form_count":6,"password_form_count":1,"uses_third_party_cookies":true}"#;
        let findings = analyze(all).unwrap();
        let ids: Vec<_> = findings.iter().map(|f| f.id).collect();
        assert_eq!(
            ids,
            [
                "browser.insecure-context",
                "browser.mixed-content",
                "browser.insecure-forms",
                "browser.third-party-scripts",
                "browser.third-party-cookies"
            ]
        );
        assert!(findings[2].detail.contains("do not identify"));
        assert!(matches!(findings[3].severity, Severity::Info));
    }

    #[test]
    fn rejects_unknown_duplicate_missing_and_wrong_types() {
        for bad in [
            CLEAN.replace("{", "{\"secret_key\": \"sensitive_sample\","),
            CLEAN.replace("{", "{\"secure_context\":true,"),
            CLEAN.replace("\"secure_context\":true,", ""),
            CLEAN.replace("true", "\"true\""),
            CLEAN.replace(":0,", ":null,"),
            CLEAN.replace(":0,", ":-1,"),
            CLEAN.replace(":0,", ":1.5,"),
            format!("[{CLEAN}]"),
            "[true,0,0,0,0,false]".into(),
            format!("{CLEAN} {CLEAN}"),
        ] {
            let err = analyze(&bad).expect_err("invalid inventory was accepted");
            assert!(!err.contains("secret_key") && !err.contains("sensitive_sample"));
        }
    }

    #[test]
    fn null_cookie_observation_is_explicit_not_false_or_missing() {
        let unknown = CLEAN.replace(
            "\"uses_third_party_cookies\":false",
            "\"uses_third_party_cookies\":null",
        );
        let findings = analyze(&unknown).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "browser.third-party-cookie-unknown");
        assert!(analyze(&CLEAN.replace(",\"uses_third_party_cookies\":false", "")).is_err());
        assert!(analyze(&CLEAN.replace("false", "\"false\"")).is_err());
    }

    #[test]
    fn limits_apply_to_each_counter_and_input_size() {
        for key in [
            "mixed_content_count",
            "insecure_form_count",
            "password_form_count",
            "third_party_script_count",
        ] {
            let before = format!("\"{key}\":0");
            assert!(analyze(&CLEAN.replace(&before, &format!("\"{key}\":1000000"))).is_ok());
            assert!(analyze(&CLEAN.replace(&before, &format!("\"{key}\":1000001"))).is_err());
        }
        assert!(
            analyze(&format!(
                "{CLEAN}{}",
                " ".repeat(MAX_INPUT_BYTES - CLEAN.len())
            ))
            .is_ok()
        );
        assert!(
            analyze(&format!(
                "{CLEAN}{}",
                " ".repeat(MAX_INPUT_BYTES + 1 - CLEAN.len())
            ))
            .is_err()
        );
    }
}
