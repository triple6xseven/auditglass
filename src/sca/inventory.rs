//! Offline inventory of declared npm package-lock v2/v3 records.
//! See https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/
//! and https://docs.npmjs.com/cli/v11/using-npm/config#omit-lockfile-registry-resolved.
//! These are locked identities, not evidence of installed packages, verified
//! registry origin, or integrity. Paths and source locations never leave here.

use super::{Inventory, MAX_LOCK_BYTES, Package, valid_package};
use crate::{imports, scope};
use semver::Version;
use serde_json::{Map, Value};
use std::{collections::BTreeMap, net::Ipv6Addr};

const MAX_RECORDS: usize = 50_000;
const MAX_PATH_BYTES: usize = 4096;
const MAX_RESOLVED_BYTES: usize = 8192;
const MAX_VERSION_BYTES: usize = 256;

/// The ordinary hoisted/nested npm layout, not arbitrary package paths.
/// Workspace/local descriptors, linked-store layouts and malformed suffixes
/// remain unknown. Accept the full chain, not merely its last path segment.
fn path_name(path: &str) -> Option<&str> {
    if path.len() > MAX_PATH_BYTES {
        return None;
    }
    let mut remaining = path;
    loop {
        let package_and_tail = remaining.strip_prefix("node_modules/")?;
        let end = if package_and_tail.starts_with('@') {
            let scope_end = package_and_tail.find('/')?;
            package_and_tail[scope_end + 1..]
                .find('/')
                .map_or(package_and_tail.len(), |offset| scope_end + 1 + offset)
        } else {
            package_and_tail.find('/').unwrap_or(package_and_tail.len())
        };
        let name = &package_and_tail[..end];
        if !valid_package(name) || name == "node_modules" {
            return None;
        }
        if end == package_and_tail.len() {
            return Some(name);
        }
        remaining = &package_and_tail[end + 1..];
    }
}

fn flag(row: &Map<String, Value>, key: &str) -> Option<bool> {
    match row.get(key) {
        None => Some(false),
        Some(value) => value.as_bool(),
    }
}

fn port_allowed(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|n| n != 0)
}

fn authority_allowed(authority: &str) -> bool {
    if let Some(ipv6) = authority.strip_prefix('[') {
        let Some((host, tail)) = ipv6.split_once(']') else {
            return false;
        };
        return host.parse::<Ipv6Addr>().is_ok()
            && (tail.is_empty() || tail.strip_prefix(':').is_some_and(port_allowed));
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if port.is_some_and(|p| !port_allowed(p)) {
        return false;
    }
    // Ordinary ASCII DNS names (including private mirrors), IPv4 literals,
    // and optional trailing DNS dot. Nothing is resolved or contacted.
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn path_allowed(path: &str) -> bool {
    if path
        .split('/')
        .any(|p| p.is_empty() || matches!(p, "." | ".."))
    {
        return false;
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if !bytes
                .get(i + 1..i + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
            {
                return false;
            }
            i += 3;
        } else if b.is_ascii_alphanumeric() || b"/@-_.~+".contains(&b) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// Restrict resolved metadata to ordinary registry tarball URL *shape*.
/// This is deliberately not DNS, registry identity verification or a URL
/// authorization routine. Credentials, queries, fragments, local/git and
/// arbitrary remote tarball locations are not admitted. No URL is returned.
fn registry_resolution(value: &str) -> bool {
    if value == "registry.npmjs.org" {
        // npm magic registry alias; the configured registry is unknown.
        return true;
    }
    if value.len() > MAX_RESOLVED_BYTES {
        return false;
    }
    let Some(rest) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    else {
        return false;
    };
    let Some((authority, path)) = rest.split_once('/') else {
        return false;
    };
    if !authority_allowed(authority) || !path_allowed(path) {
        return false;
    }
    // Public registry and conventional private registry mirrors use
    // .../<package>/-/<package-version>.tgz. This syntactic marker does
    // not establish that the URL serves the declared package/version.
    let Some((prefix, file)) = path.rsplit_once("/-/") else {
        return false;
    };
    !prefix.is_empty()
        && !file.contains('/')
        && file
            .strip_suffix(".tgz")
            .is_some_and(|stem| !stem.is_empty())
}

fn admit<'a>(path: &'a str, value: &'a Value) -> Option<(&'a str, Version, bool)> {
    let path_name = path_name(path)?;
    let row = value.as_object()?;
    if flag(row, "link")? || flag(row, "inBundle")? {
        return None;
    }
    // npm alias rows retain the installation key under node_modules but
    // may provide a separate actual package name. Prefer that explicitly
    // supplied name; never fall back from malformed explicit metadata.
    let name = match row.get("name") {
        Some(value) => value.as_str()?,
        None => path_name,
    };
    if !valid_package(name) {
        return None;
    }
    let version = row.get("version")?.as_str()?;
    if version.len() > MAX_VERSION_BYTES {
        return None;
    }
    let version = Version::parse(version).ok()?;
    if let Some(resolved) = row.get("resolved")
        && !registry_resolution(resolved.as_str()?)
    {
        return None;
    }
    // Omission of resolved is permitted by npm configuration; no source
    // identity is inferred from its absence. Integrity is not verified.
    if let Some(integrity) = row.get("integrity")
        && !integrity
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= MAX_RESOLVED_BYTES)
    {
        return None;
    }
    let dev = flag(row, "dev")?;
    let dev_optional = flag(row, "devOptional")?;
    // An optional child of a dev dependency can have both dev & optional.
    // devOptional describes a connection to a non-dev optional branch.
    let _ = flag(row, "optional")?;
    Some((name, version, dev && !dev_optional))
}

pub(super) fn parse(input: &str) -> Result<Inventory, &'static str> {
    scope::validate_artifact(input.as_bytes(), MAX_LOCK_BYTES)?;
    let document = imports::strict_value(input, MAX_LOCK_BYTES)?;
    let root = document.as_object().ok_or("npm lockfile object required")?;
    if !matches!(
        root.get("lockfileVersion").and_then(Value::as_u64),
        Some(2 | 3)
    ) {
        return Err("unsupported npm lockfile version");
    }
    let packages = root
        .get("packages")
        .and_then(Value::as_object)
        .ok_or("npm lockfile packages object required")?;
    let records = packages.len() - usize::from(packages.contains_key(""));
    if records > MAX_RECORDS {
        return Err("npm lockfile package record limit exceeded");
    }
    let mut unknown = 0usize;
    let mut grouped: BTreeMap<(&str, Version), (usize, bool)> = BTreeMap::new();
    for (path, value) in packages {
        if path.is_empty() {
            continue;
        }
        let Some((name, version, dev_only)) = admit(path, value) else {
            unknown += 1;
            continue;
        };
        let entry = grouped.entry((name, version)).or_insert((0, true));
        entry.0 += 1;
        entry.1 &= dev_only;
    }
    Ok(Inventory {
        records,
        unknown,
        packages: grouped
            .into_iter()
            .map(|((name, version), (occurrences, dev_only))| Package {
                name: name.into(),
                version,
                occurrences,
                dev_only,
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn inventory(packages: Value) -> Inventory {
        parse(&json!({"lockfileVersion":3,"packages":packages}).to_string()).unwrap()
    }

    #[test]
    fn root_exclusion_nested_scoped_alias_and_exact_version_deduplication() {
        let actual = inventory(json!({
            "": {"name":"root-private","version":"1.0.0"},
            "node_modules/alias": {"name":"@scope/real","version":"1.2.3","dev":true},
            "node_modules/wrapper/node_modules/@scope/real": {"version":"1.2.3","dev":true,"optional":true},
            "node_modules/@scope/real": {"version":"1.2.3","resolved":"https://registry.npmjs.org/@scope/real/-/real-1.2.3.tgz"},
            "node_modules/older/node_modules/@scope/real": {"version":"1.2.2","dev":true},
            "node_modules/other": {"version":"1.0.0-beta.1+build","resolved":"http://registry.internal:4873/npm/other/-/other-1.0.0-beta.1.tgz","dev":true},
            "node_modules/other-copy": {"name":"other","version":"1.0.0-beta.1+build","dev":true,"devOptional":true}
        }));
        assert_eq!((actual.records, actual.unknown), (6, 0));
        let packages: Vec<_> = actual
            .packages
            .iter()
            .map(|p| {
                (
                    p.name.as_str(),
                    p.version.to_string(),
                    p.occurrences,
                    p.dev_only,
                )
            })
            .collect();
        assert_eq!(
            packages,
            [
                ("@scope/real", "1.2.2".to_owned(), 1, true),
                ("@scope/real", "1.2.3".to_owned(), 3, false),
                ("other", "1.0.0-beta.1+build".to_owned(), 2, false),
            ]
        );
    }

    #[test]
    fn unsupported_or_invalid_records_are_unknown_once_not_silently_admitted() {
        let actual = inventory(json!({
            "node_modules/workspace": {"link":true,"resolved":"packages/local","version":"1.0.0"},
            "packages/local": {"name":"workspace","version":"1.0.0"},
            "node_modules/git": {"version":"1.0.0","resolved":"git+https://git.example/repo#commit"},
            "node_modules/local": {"version":"1.0.0","resolved":"file:../local.tgz"},
            "node_modules/arbitrary": {"version":"1.0.0","resolved":"https://example.test/other.tgz"},
            "node_modules/credentialed": {"version":"1.0.0","resolved":"https://user:secret@example.test/pkg/-/pkg-1.0.0.tgz"},
            "node_modules/signed": {"version":"1.0.0","resolved":"https://example.test/pkg/-/pkg-1.0.0.tgz?secret=value"},
            "node_modules/bundled": {"version":"1.0.0","inBundle":true},
            "node_modules/uninstalled": {"optional":true,"peer":true},
            "node_modules/range": {"version":"^1.0.0"},
            "node_modules/bad-name": {"name":"../../private","version":"1.0.0"},
            "node_modules/bad-flags": {"version":"1.0.0","dev":"true"},
            "node_modules/bad-object": false,
            "node_modules/array": [],
            "node_modules/bad-resolved": {"version":"1.0.0","resolved":null},
            "node_modules/bad-integrity": {"version":"1.0.0","integrity":false},
            "node_modules/../node_modules/up": {"version":"1.0.0"}
        }));
        assert_eq!(
            (actual.records, actual.unknown, actual.packages.len()),
            (17, 17, 0)
        );
        let debug = format!("{actual:?}");
        assert!(!debug.contains("secret"));
        assert!(!debug.contains("private"));
    }

    #[test]
    fn registry_shape_and_layout_are_conservative_and_never_resolved() {
        for path in [
            "node_modules/pkg",
            "node_modules/@s/pkg",
            "node_modules/a/node_modules/@s/pkg",
        ] {
            assert!(path_name(path).is_some());
        }
        for path in [
            "",
            "pkg",
            "node_modules/",
            "node_modules/@s",
            "node_modules/@s/",
            "node_modules/a/",
            "node_modules//a",
            "node_modules/a/extra",
            "node_modules/a/node_modules",
            "node_modules/a/../node_modules/b",
            "packages/work/node_modules/pkg",
            "node_modules/.store/pkg",
            "node_modules\\pkg",
        ] {
            assert!(path_name(path).is_none());
        }
        for url in [
            "registry.npmjs.org",
            "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
            "https://mirror.internal/archive/@scope/pkg/-/pkg.tgz",
            "http://registry:4873/npm/@scope%2Fpkg/-/pkg.tgz",
            "http://[::1]:4873/pkg/-/pkg.tgz",
        ] {
            assert!(registry_resolution(url));
        }
        for url in [
            "",
            "file:pkg.tgz",
            "git+https://host/pkg/-/pkg.tgz",
            "https://user@host/pkg/-/pkg.tgz",
            "https://host:0/pkg/-/pkg.tgz",
            "https://host:invalid/pkg/-/pkg.tgz",
            "https://host/pkg/-/pkg.tgz#fragment",
            "https://host/pkg/-/pkg.tgz?token=x",
            "https://host/pkg/../-/pkg.tgz",
            "https://host/pkg/-/pkg.tgz/other",
            "https://host/pkg/-/.tgz",
            "https://host/pkg/-/pkg%2.tgz",
            "https://host/pkg/-/pkg file.tgz",
            "https://host\\other/pkg/-/pkg.tgz",
        ] {
            assert!(!registry_resolution(url));
        }
    }

    #[test]
    fn strict_v2_v3_shape_and_duplicate_json_fields() {
        assert_eq!(parse(r#"{"lockfileVersion":2,"packages":{"":{"version":"1.0.0"}},"dependencies":{"ignored":{"version":"9.0.0"}}}"#).unwrap().records,0);
        assert!(parse("\u{feff}{\"lockfileVersion\":3,\"packages\":{}}").is_ok());
        for raw in [
            r#"[]"#,
            r#"{"lockfileVersion":1,"packages":{}}"#,
            r#"{"lockfileVersion":3.0,"packages":{}}"#,
            r#"{"lockfileVersion":"3","packages":{}}"#,
            r#"{"lockfileVersion":3}"#,
            r#"{"lockfileVersion":3,"packages":[]}"#,
            r#"{"lockfileVersion":3,"lockfileVersion":3,"packages":{}}"#,
            r#"{"lockfileVersion":3,"packages":{"node_modules/pkg":{},"node_modules/pkg":{}}}"#,
            r#"{"lockfileVersion":3,"packages":{"node_modules/pkg":{"version":"1.0.0","version":"2.0.0"}}}"#,
        ] {
            assert!(parse(raw).is_err());
        }
    }

    #[test]
    fn omitted_registry_metadata_and_dev_optional_flag_have_explicit_meaning() {
        let actual = inventory(json!({
            "node_modules/a": {"version":"1.0.0","dev":true,"optional":true},
            "node_modules/b": {"version":"1.0.0","devOptional":true},
            "node_modules/c": {"version":"1.0.0","resolved":"registry.npmjs.org"},
            "node_modules/d": {"version":"1.0.0","optional":"true"},
            "node_modules/e": {"version":format!("1.0.0+{}","x".repeat(MAX_VERSION_BYTES))}
        }));
        assert_eq!((actual.records, actual.unknown), (5, 2));
        assert_eq!(
            actual
                .packages
                .iter()
                .map(|p| (p.name.as_str(), p.dev_only))
                .collect::<Vec<_>>(),
            [("a", true), ("b", false), ("c", false)]
        );
    }

    #[test]
    fn root_does_not_consume_the_record_cap_and_build_metadata_stays_exact() {
        let mut rows = Map::new();
        rows.insert("".into(), json!({"version":"1.0.0"}));
        for i in 0..MAX_RECORDS {
            rows.insert(format!("node_modules/p{i}"), Value::Null);
        }
        let full = inventory(Value::Object(rows.clone()));
        assert_eq!((full.records, full.unknown), (MAX_RECORDS, MAX_RECORDS));
        rows.insert("node_modules/overflow".into(), Value::Null);
        assert!(parse(&json!({"lockfileVersion":3,"packages":rows}).to_string()).is_err());

        let exact = inventory(json!({
            "node_modules/a": {"version":"1.0.0+one"},
            "node_modules/a-copy": {"name":"a","version":"1.0.0+two"}
        }));
        assert_eq!(exact.packages.len(), 2);
    }
}
