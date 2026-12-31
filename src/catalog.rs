//! Static registry of review rule identities and input contracts.
//! No identifier can dispatch an external program, network probe, or payload.

use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct RuleDescriptor {
    pub id: &'static str,
    pub source: &'static str,
    pub observation: &'static str,
}
macro_rules! rule {
    ($id:literal,$source:literal,$observation:literal) => {
        RuleDescriptor {
            id: $id,
            source: $source,
            observation: $observation,
        }
    };
}
pub const RULES: &[RuleDescriptor] = &[
    rule!(
        "advisory.exact-match",
        "local-advisory",
        "Exact supplied component/version match summary; not confirmed vulnerable"
    ),
    rule!(
        "browser.insecure-context",
        "browser-inventory",
        "Secure context not reported"
    ),
    rule!(
        "browser.insecure-forms",
        "browser-inventory",
        "HTTP form destinations reported"
    ),
    rule!(
        "browser.mixed-content",
        "browser-inventory",
        "Potential mixed-content references"
    ),
    rule!(
        "browser.third-party-cookie-unknown",
        "browser-inventory",
        "Cookie evidence not measured"
    ),
    rule!(
        "browser.third-party-cookies",
        "browser-inventory",
        "Third-party cookie use reported"
    ),
    rule!(
        "browser.third-party-scripts",
        "browser-inventory",
        "Cross-origin script references"
    ),
    rule!(
        "cookie.host-prefix",
        "response-headers",
        "Host-prefixed cookie declaration does not meet explicit attribute policy"
    ),
    rule!(
        "cookie.httponly",
        "response-headers",
        "HttpOnly flag missing"
    ),
    rule!(
        "cookie.none-insecure",
        "response-headers",
        "SameSite=None without Secure"
    ),
    rule!(
        "cookie.samesite",
        "response-headers",
        "Explicit SameSite policy absent or invalid"
    ),
    rule!("cookie.secure", "response-headers", "Secure flag missing"),
    rule!(
        "cookie.secure-prefix",
        "response-headers",
        "Secure-prefixed cookie lacks Secure attribute"
    ),
    rule!(
        "cookie.unparsed",
        "response-headers",
        "Unrecognized cookie format"
    ),
    rule!(
        "doc.csp",
        "response-headers",
        "Enforcing CSP header not observed"
    ),
    rule!("doc.framing", "response-headers", "Review embedding policy"),
    rule!(
        "doc.referrer-default",
        "response-headers",
        "Recognized referrer policy not observed"
    ),
    rule!(
        "doc.referrer-wide",
        "response-headers",
        "Broad referrer policy"
    ),
    rule!(
        "doc.type-unknown",
        "response-headers",
        "Document media type unknown"
    ),
    rule!(
        "header.projection-limited",
        "response-headers",
        "Filtered or edited evidence; header controls not assessed"
    ),
    rule!(
        "header.projection-redacted",
        "response-headers",
        "CSP, framing and cookie evidence not collected"
    ),
    rule!("hsts.absent", "response-headers", "HSTS not observed"),
    rule!(
        "hsts.age",
        "response-headers",
        "Positive HSTS max-age not observed"
    ),
    rule!("hsts.multiple", "response-headers", "Multiple HSTS fields"),
    rule!(
        "mime.nosniff",
        "response-headers",
        "Missing or ambiguous nosniff setting"
    ),
];
pub fn lookup(id: &str) -> Option<&'static RuleDescriptor> {
    RULES
        .binary_search_by_key(&id, |entry| entry.id)
        .ok()
        .map(|i| &RULES[i])
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_rule_ids_are_stable_unique_sorted() {
        assert!(RULES.windows(2).all(|pair| pair[0].id < pair[1].id));
        for rule in RULES {
            assert_eq!(lookup(rule.id).unwrap().id, rule.id);
        }
        assert!(lookup("unknown.secret-marker").is_none());
    }
}
