//! Admission for a manually authored, strictly loopback-only lab manifest.
//! An admitted manifest is a set of bounded expectations, not permission to
//! expand scope, follow redirects, resolve names, or contact any endpoint.
//! Parsing does not access files, the network, or any running service.

use serde_json::{Map, Value};
use std::{collections::BTreeSet, fmt};

pub const MAX_MANIFEST_BYTES: usize = 32 * 1024;
const MAX_PROBES: usize = 4;
const MAX_PATH_BYTES: usize = 512;
const MAX_RULES: usize = 32;

/// A validated, explicit set of distinct loopback probes. Construction is
/// restricted to this module so callers cannot bypass manifest admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabManifest {
    case_id: String,
    probes: Vec<ProbeSpec>,
}

impl LabManifest {
    pub fn case_id(&self) -> &str {
        &self.case_id
    }

    pub fn probes(&self) -> &[ProbeSpec] {
        &self.probes
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProbeSpec {
    id: String,
    port: u16,
    path: String,
    expected_status: u16,
    expected_rules: Vec<String>,
}

impl ProbeSpec {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn expected_status(&self) -> u16 {
        self.expected_status
    }

    /// Canonical, sorted set of exact response-header rule identities.
    pub fn expected_rules(&self) -> &[String] {
        &self.expected_rules
    }

    /// Explicit local HTTP endpoint only. No user-provided host or scheme,
    /// URL resolution, query, target expansion or authority replacement.
    pub fn endpoint(&self) -> String {
        format!("http://127.0.0.1:{}{}", self.port, self.path)
    }
}

impl fmt::Debug for ProbeSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Avoid exposing a potentially sensitive selected resource path to
        // generic diagnostic output. Endpoint and raw manifest are omitted.
        f.debug_struct("ProbeSpec")
            .field("id", &self.id)
            .field("expected_status", &self.expected_status)
            .field("expected_rules", &self.expected_rules)
            .finish_non_exhaustive()
    }
}

fn object<'a>(value: &'a Value, expected: &[&str]) -> Result<&'a Map<String, Value>, &'static str> {
    let fields = value.as_object().ok_or("manifest object required")?;
    if fields.len() != expected.len() || !expected.iter().all(|key| fields.contains_key(*key)) {
        return Err("manifest has missing or unrecognized fields");
    }
    Ok(fields)
}

fn label(value: &Value) -> Result<&str, &'static str> {
    let id = value.as_str().ok_or("manifest label must be text")?;
    crate::scope::validate_case_id(id).map_err(|_| "invalid manifest label")?;
    Ok(id)
}

fn integer(value: &Value, min: u16, max: u16) -> Result<u16, &'static str> {
    value
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| (min..=max).contains(n))
        .ok_or("manifest integer missing or outside allowed bounds")
}

fn path(value: &Value) -> Result<&str, &'static str> {
    let path = value.as_str().ok_or("manifest path must be text")?;
    if path.len() > MAX_PATH_BYTES
        || !path.starts_with('/')
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
        || path.contains("//")
        || path.split('/').any(|segment| matches!(segment, "." | ".."))
    {
        return Err("manifest path must be a bounded absolute simple ASCII path");
    }
    Ok(path)
}

fn rules(value: &Value) -> Result<Vec<String>, &'static str> {
    let rows = value
        .as_array()
        .ok_or("manifest expected_rules array required")?;
    if rows.len() > MAX_RULES {
        return Err("manifest rule limit exceeded");
    }
    let mut ids = BTreeSet::new();
    for row in rows {
        let id = row.as_str().ok_or("manifest rule ID must be text")?;
        let descriptor = crate::catalog::lookup(id).ok_or("unknown manifest rule ID")?;
        if descriptor.source != "response-headers" {
            return Err("manifest rule is not a response-header rule");
        }
        if !ids.insert(id) {
            return Err("duplicate manifest rule ID");
        }
    }
    Ok(ids.into_iter().map(str::to_owned).collect())
}

pub fn parse_manifest(input: &str) -> Result<LabManifest, &'static str> {
    crate::scope::validate_artifact(input.as_bytes(), MAX_MANIFEST_BYTES)?;
    // strict_value handles one leading UTF-8 BOM, JSON duplicate keys and
    // trailing content. Explicitly reject a second BOM before parsing.
    if input
        .strip_prefix('\u{feff}')
        .is_some_and(|tail| tail.starts_with('\u{feff}'))
    {
        return Err("multiple leading UTF-8 BOMs");
    }
    let value = crate::imports::strict_value(input, MAX_MANIFEST_BYTES)?;
    let fields = object(&value, &["schema", "case_id", "probes"])?;
    if fields["schema"].as_u64() != Some(1) {
        return Err("unsupported lab manifest schema");
    }
    let case_id = label(&fields["case_id"])?;
    let entries = fields["probes"]
        .as_array()
        .ok_or("manifest probes array required")?;
    if !(1..=MAX_PROBES).contains(&entries.len()) {
        return Err("manifest must specify one to four probes");
    }
    let mut probes = Vec::with_capacity(entries.len());
    let mut ids = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    for entry in entries {
        let fields = object(
            entry,
            &["id", "port", "path", "expected_status", "expected_rules"],
        )?;
        let id = label(&fields["id"])?;
        let port = integer(&fields["port"], 1, u16::MAX)?;
        let path = path(&fields["path"])?;
        if !ids.insert(id) {
            return Err("duplicate manifest probe ID");
        }
        if !endpoints.insert((port, path)) {
            return Err("duplicate manifest endpoint");
        }
        probes.push(ProbeSpec {
            id: id.to_owned(),
            port,
            path: path.to_owned(),
            expected_status: integer(&fields["expected_status"], 200, 599)?,
            expected_rules: rules(&fields["expected_rules"])?,
        });
    }
    Ok(LabManifest {
        case_id: case_id.to_owned(),
        probes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn probe(id: &str, port: u16, path: &str) -> Value {
        json!({"id":id,"port":port,"path":path,"expected_status":200,"expected_rules":["mime.nosniff","hsts.absent","doc.csp"]})
    }

    fn manifest(probes: Vec<Value>) -> Value {
        json!({"schema":1,"case_id":"Lab-1","probes":probes})
    }

    fn parse(value: Value) -> Result<LabManifest, &'static str> {
        parse_manifest(&value.to_string())
    }

    #[test]
    fn canonical_rules_and_preserved_probe_order_are_explicit() {
        let mut a = probe("a", 39122, "/private-resource/first~_x-01.txt/");
        a["expected_rules"] = json!([
            "mime.nosniff",
            "header.projection-redacted",
            "doc.csp",
            "header.projection-limited"
        ]);
        let mut b = probe("b", 65535, "/");
        b["expected_status"] = json!(599);
        b["expected_rules"] = json!([]);
        let value = manifest(vec![b, a]);
        let result = parse(value).unwrap();
        assert_eq!(result.case_id(), "Lab-1");
        assert_eq!(result.probes().len(), 2);
        let b = &result.probes()[0];
        assert_eq!(b.id(), "b");
        assert_eq!(b.port(), 65535);
        assert_eq!(b.path(), "/");
        assert_eq!(b.endpoint(), "http://127.0.0.1:65535/");
        assert_eq!(b.expected_status(), 599);
        assert!(b.expected_rules().is_empty());
        let a = &result.probes()[1];
        assert_eq!(a.id(), "a");
        assert_eq!(a.expected_status(), 200);
        assert_eq!(
            a.expected_rules(),
            [
                "doc.csp",
                "header.projection-limited",
                "header.projection-redacted",
                "mime.nosniff"
            ]
        );
        assert_eq!(
            a.endpoint(),
            "http://127.0.0.1:39122/private-resource/first~_x-01.txt/"
        );
        assert!(!format!("{result:?}").contains("private-resource"));
    }

    #[test]
    fn endpoint_authority_and_path_expansion_are_never_admitted() {
        for path in [
            "",
            "relative",
            "//host",
            "/a//b",
            "/.",
            "/..",
            "/a/../b",
            "/a/.",
            "/%2e%2e",
            "/x?query",
            "/x#fragment",
            "/user@host",
            "/a:b",
            "/a\\b",
            "/a b",
            "/a\u{7f}",
            "/a\n",
            "/a\0",
            "/é",
        ] {
            assert!(parse(manifest(vec![probe("p", 1, path)])).is_err());
        }
        let max = format!("/{}", "a".repeat(MAX_PATH_BYTES - 1));
        assert!(parse(manifest(vec![probe("p", 1, &max)])).is_ok());
        assert!(parse(manifest(vec![probe("p", 1, &(max + "a"))])).is_err());
        for path in ["/", "/.hidden", "/a..b", "/a/", "/~foo"] {
            assert!(parse(manifest(vec![probe("p", 1, path)])).is_ok());
        }
        let mut p = probe("p", 1, "/");
        for port in [json!(0), json!(-1), json!(65536), json!(1.0), json!("80")] {
            p["port"] = port;
            assert!(parse(manifest(vec![p.clone()])).is_err());
        }
    }

    #[test]
    fn shape_labels_bounds_and_duplicate_fields_fail_closed() {
        assert!(parse(manifest(vec![])).is_err());
        let four: Vec<_> = (1..=4).map(|p| probe(&format!("P{p}"), p, "/")).collect();
        assert_eq!(parse(manifest(four.clone())).unwrap().probes().len(), 4);
        let mut five = four;
        five.push(probe("P5", 5, "/"));
        assert!(parse(manifest(five)).is_err());
        assert!(parse(manifest(vec![probe("p", 1, "/"), probe("p", 2, "/")])).is_err());
        assert!(parse(manifest(vec![probe("p", 1, "/"), probe("q", 1, "/")])).is_err());
        assert!(
            parse(manifest(vec![
                probe("p", 1, "/"),
                probe("q", 1, "/different")
            ]))
            .is_ok()
        );
        for id in ["", "-invalid", "a/b", "a b", "а", "a\0b"] {
            assert!(parse(manifest(vec![probe(id, 1, "/")])).is_err());
        }
        for status in [
            json!(199),
            json!(600),
            json!(200.0),
            json!("200"),
            json!(null),
        ] {
            let mut p = probe("p", 1, "/");
            p["expected_status"] = status;
            assert!(parse(manifest(vec![p])).is_err());
        }
        let original = manifest(vec![probe("p", 1, "/")]);
        for (field, invalid) in [
            ("schema", json!(1.0)),
            ("case_id", json!([])),
            ("probes", json!({})),
        ] {
            let mut v = original.clone();
            v[field] = invalid;
            assert!(parse(v).is_err());
        }
        for field in ["schema", "case_id", "probes"] {
            let mut v = original.clone();
            v.as_object_mut().unwrap().remove(field);
            assert!(parse(v).is_err());
        }
        for field in ["id", "port", "path", "expected_status", "expected_rules"] {
            let mut p = probe("p", 1, "/");
            p.as_object_mut().unwrap().remove(field);
            assert!(parse(manifest(vec![p])).is_err());
        }
        let mut v = original.clone();
        v["private-canary"] = json!("sensitive");
        assert!(!parse(v).unwrap_err().contains("private-canary"));
        let mut p = probe("p", 1, "/");
        p["host"] = json!("example.invalid");
        assert!(parse(manifest(vec![p])).is_err());
        let mut p = probe("p", 1, "/");
        p["url"] = json!("http://example.invalid");
        assert!(parse(manifest(vec![p])).is_err());
        let duplicate = r#"{"schema":1,"case_id":"a","probes":[{"id":"p","port":1,"port":2,"path":"/","expected_status":200,"expected_rules":[] }]}"#;
        assert!(parse_manifest(duplicate).is_err());
        let duplicate = r#"{"schema":1,"schema":1,"case_id":"a","probes":[]}"#;
        assert!(parse_manifest(duplicate).is_err());
        let text = original.to_string();
        assert!(parse_manifest(&format!("{text}{{}}")).is_err());
        assert!(parse_manifest(&format!("\u{feff}{text}")).is_ok());
        assert!(parse_manifest(&format!("\u{feff}\u{feff}{text}")).is_err());
        let boundary = text.clone() + &" ".repeat(MAX_MANIFEST_BYTES - text.len());
        assert!(parse_manifest(&boundary).is_ok());
        assert!(parse_manifest(&(boundary + " ")).is_err());
    }

    #[test]
    fn expected_rules_are_only_known_exact_response_header_identities() {
        let exact: Vec<_> = crate::catalog::RULES
            .iter()
            .filter(|r| r.source == "response-headers")
            .map(|r| r.id)
            .collect();
        let mut p = probe("p", 1, "/");
        p["expected_rules"] = json!(exact);
        assert!(parse(manifest(vec![p])).is_ok());
        for bad in [
            json!(["mime.nosniff", "mime.nosniff"]),
            json!(["advisory.exact-match"]),
            json!(["browser.mixed-content"]),
            json!(["Cookie.samesite"]),
            json!(["secret.invalid"]),
            json!(["mime.nosniff "]),
            json!([42]),
            json!(null),
            json!({}),
        ] {
            let mut p = probe("p", 1, "/");
            p["expected_rules"] = bad;
            assert!(parse(manifest(vec![p])).is_err());
        }
        let mut p = probe("p", 1, "/");
        p["expected_rules"] = json!(vec!["mime.nosniff"; MAX_RULES + 1]);
        assert!(parse(manifest(vec![p])).is_err());
    }
}
