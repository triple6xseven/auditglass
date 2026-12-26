//! Offline inspection of explicitly supplied npm lockfile v2/v3 packages.
//! Sources: https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/
//! and https://docs.npmjs.com/cli/v11/using-npm/config#omit-lockfile-registry-resolved.
//! Neither registry/package resolution nor installation is performed.
use super::{MAX_OBSERVATIONS, MAX_RECORDS, Observation, Scan};
use crate::Severity;
use serde_json::{Map, Value};

const MAX_FIELD_BYTES: usize = 8192;
const MAX_LOCATION_BYTES: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Http,
    Https,
    RegistryAlias,
    Git { http: bool },
    Local,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Integrity {
    Missing,
    Sha1Only,
    StrongMetadata,
    Unrecognized,
}

fn field<'a>(record: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, &'static str> {
    match record.get(key) {
        None => Ok(None),
        Some(Value::String(s)) if s.len() <= MAX_FIELD_BYTES => Ok(Some(s)),
        _ => Err("npm lockfile contains an invalid metadata field"),
    }
}

fn flag(record: &Map<String, Value>, key: &str) -> Result<bool, &'static str> {
    match record.get(key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err("npm lockfile contains an invalid metadata flag"),
    }
}

fn prefix(value: &str, tag: &str) -> bool {
    value
        .get(..tag.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(tag))
}

// Recognize enough structure to classify an explicitly supplied scheme.
// Never resolve it, inspect credentials, or assume where it would download.
fn hierarchical(value: &str, scheme: &str) -> bool {
    if !prefix(value, scheme) {
        return false;
    }
    let rest = &value[scheme.len()..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.is_empty()
        && !rest
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
}

fn classify_source(resolved: Option<&str>, location: &str) -> Source {
    let Some(value) = resolved.filter(|v| !v.is_empty()) else {
        // Workspace target rows are normally outside node_modules and do not
        // contain a fetched artifact URL. Link rows are handled separately.
        return if !location.split('/').any(|part| part == "node_modules") {
            Source::Local
        } else {
            // npm can legitimately omit resolved registry URLs. A missing URL
            // must not be interpreted as either a local or secure remote URL.
            Source::Unknown
        };
    };
    if hierarchical(value, "http://") {
        Source::Http
    } else if hierarchical(value, "https://") {
        Source::Https
    } else if value == "registry.npmjs.org" {
        // npm's magic registry alias does not identify the actual registry.
        Source::RegistryAlias
    } else if hierarchical(value, "git+http://") {
        Source::Git { http: true }
    } else if ["git+https://", "git+ssh://", "git://", "ssh://"]
        .iter()
        .any(|scheme| hierarchical(value, scheme))
        || [
            "git+file:",
            "github:",
            "gitlab:",
            "bitbucket:",
            "gist:",
            "git@",
        ]
        .iter()
        .any(|scheme| prefix(value, scheme) && value.len() > scheme.len())
    {
        Source::Git { http: false }
    } else if value.starts_with("//") {
        // A scheme-relative URI can also resemble a local UNC path.
        Source::Unknown
    } else if ["file:", "link:", "workspace:"]
        .iter()
        .any(|scheme| prefix(value, scheme) && value.len() > scheme.len())
        || value.starts_with(['/', '\\'])
        || value.starts_with("./")
        || value.starts_with("../")
        || value.starts_with(".\\")
        || value.starts_with("..\\")
        || windows_absolute(value)
    {
        Source::Local
    } else {
        Source::Unknown
    }
}

fn windows_absolute(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\')
}

fn base64_digit(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

// Shape only. We have no artifact bytes to authenticate, compare or hash.
// Accept padded or unpadded base64, including its URL-safe variant.
fn digest_shape(digest: &str, bytes: usize) -> bool {
    let core = digest.trim_end_matches('=');
    let padding = digest.len() - core.len();
    let expected = (bytes * 8).div_ceil(6);
    let expected_padding = (4 - expected % 4) % 4;
    if core.len() != expected || (padding != 0 && padding != expected_padding) {
        return false;
    }
    let mut last = 0;
    for b in core.bytes() {
        let Some(n) = base64_digit(b) else {
            return false;
        };
        last = n;
    }
    // A complete digest should not contain non-zero unused terminal bits.
    let unused = expected * 6 - bytes * 8;
    last & ((1u8 << unused) - 1) == 0
}

fn classify_integrity(integrity: Option<&str>) -> Integrity {
    let Some(value) = integrity else {
        return Integrity::Missing;
    };
    let mut sha1 = false;
    let mut sha2 = false;
    for entry in value.split_ascii_whitespace() {
        let (hash, options) = entry.split_once('?').unwrap_or((entry, ""));
        if !options.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Integrity::Unrecognized;
        }
        let Some((algorithm, digest)) = hash.split_once('-') else {
            return Integrity::Unrecognized;
        };
        let bytes = match algorithm {
            "sha1" => 20,
            "sha256" => 32,
            "sha384" => 48,
            "sha512" => 64,
            // There could be a stronger algorithm we do not understand.
            // Never call a mixed or unknown set SHA1-only.
            _ => return Integrity::Unrecognized,
        };
        if !digest_shape(digest, bytes) {
            return Integrity::Unrecognized;
        }
        if algorithm == "sha1" {
            sha1 = true;
        } else {
            sha2 = true;
        }
    }
    if sha2 {
        Integrity::StrongMetadata
    } else if sha1 {
        Integrity::Sha1Only
    } else {
        Integrity::Missing
    }
}

fn add(
    scan: &mut Scan,
    location: usize,
    id: &'static str,
    severity: Severity,
    detail: &'static str,
) -> Result<(), &'static str> {
    if scan.observations.len() >= MAX_OBSERVATIONS {
        return Err("npm lockfile exceeds observation limit");
    }
    scan.observations.push(Observation {
        id,
        severity,
        detail,
        location,
    });
    Ok(())
}

/// Each location is the one-based index of a lexically sorted package key,
/// excluding the root entry (""). Hidden lockfiles can omit the root entirely.
/// Unknown counts records for which the explicit remote provenance and
/// recognized artifact integrity metadata are not both available/applicable.
/// No claim is made about effective registry settings, downloaded content,
/// package safety, or whether a reported install script was executed.
pub fn parse(value: &Value) -> Result<Scan, &'static str> {
    let root = value.as_object().ok_or("npm lockfile must be an object")?;
    if !matches!(
        root.get("lockfileVersion").and_then(Value::as_u64),
        Some(2 | 3)
    ) {
        return Err("npm lockfile version must be 2 or 3");
    }
    let packages = root
        .get("packages")
        .and_then(Value::as_object)
        .ok_or("npm lockfile packages table must be an object")?;
    if packages.len() > MAX_RECORDS {
        return Err("npm lockfile exceeds package record limit");
    }
    // Explicit sort avoids depending on serde_json's preserve_order feature.
    let mut ordered: Vec<_> = packages.iter().collect();
    ordered.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let mut scan = Scan::default();

    for (key, value) in ordered {
        if key.len() > MAX_LOCATION_BYTES || key.chars().any(char::is_control) {
            return Err("npm lockfile contains an invalid package record key");
        }
        let record = value
            .as_object()
            .ok_or("npm lockfile package record must be an object")?;
        let resolved = field(record, "resolved")?;
        let integrity = field(record, "integrity")?;
        let link = flag(record, "link")?;
        let bundled = flag(record, "inBundle")?;
        let install = flag(record, "hasInstallScript")?;
        if key.is_empty() {
            // The root project is not a dependency artifact.
            continue;
        }
        scan.inspected += 1;
        let location = scan.inspected;
        let source = classify_source(resolved, key);
        let mut unknown = true;

        if link {
            add(
                &mut scan,
                location,
                "npm.link_source",
                Severity::Info,
                "A symbolic link is explicitly recorded. Remote artifact integrity is not established by this row.",
            )?;
        } else {
            match source {
                Source::Http | Source::Git { http: true } => {
                    add(
                        &mut scan,
                        location,
                        "npm.http_source",
                        Severity::Medium,
                        "The recorded source uses an explicit HTTP scheme; encrypted transport is not indicated.",
                    )?;
                }
                _ => {}
            }
            match source {
                Source::Git { .. } => {
                    add(
                        &mut scan,
                        location,
                        "npm.git_source",
                        Severity::Info,
                        "Git provenance is recorded; registry artifact integrity is not established by this row.",
                    )?;
                }
                Source::Local => {
                    add(
                        &mut scan,
                        location,
                        "npm.local_source",
                        Severity::Info,
                        "A local source or direct workspace/project record is indicated; remote artifact integrity is not established by this row.",
                    )?;
                }
                _ => {}
            }

            // npm's bundled dependencies are obtained from their parent archive,
            // not necessarily independently from the recorded registry location.
            if !bundled
                && matches!(
                    source,
                    Source::Http | Source::Https | Source::RegistryAlias | Source::Unknown
                )
            {
                let explicit_remote =
                    matches!(source, Source::Http | Source::Https | Source::RegistryAlias);
                match classify_integrity(integrity) {
                    Integrity::Missing => {
                        if explicit_remote {
                            add(
                                &mut scan,
                                location,
                                "npm.integrity_missing",
                                Severity::Medium,
                                "An explicit remote artifact source has no recorded integrity digest.",
                            )?;
                        }
                    }
                    Integrity::Sha1Only => {
                        add(
                            &mut scan,
                            location,
                            "npm.integrity_sha1",
                            Severity::Low,
                            "The supplied artifact integrity metadata lists only SHA-1, a weaker digest than SHA-2.",
                        )?;
                        unknown = !matches!(source, Source::Http | Source::Https);
                    }
                    Integrity::StrongMetadata => {
                        unknown = !matches!(source, Source::Http | Source::Https);
                    }
                    Integrity::Unrecognized => {
                        add(
                            &mut scan,
                            location,
                            "npm.integrity_unrecognized",
                            Severity::Info,
                            "The supplied integrity metadata is malformed or unsupported by this review; its digest strength is unknown.",
                        )?;
                    }
                }
            }
        }

        if install {
            add(
                &mut scan,
                location,
                "npm.install_script",
                Severity::Info,
                "The lockfile explicitly records an install lifecycle script. Its content, execution and intent are not assessed.",
            )?;
        }
        if unknown {
            scan.unknown += 1;
        }
    }
    scan.observations
        .sort_unstable_by_key(|o| (o.location, o.id));
    Ok(scan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SHA1: &str = "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const SHA256: &str = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const SHA384: &str = "sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const SHA512: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

    fn scan(packages: Value) -> Scan {
        parse(&json!({"lockfileVersion":3,"packages":packages})).unwrap()
    }

    fn ids(scan: &Scan) -> Vec<(usize, &'static str)> {
        scan.observations
            .iter()
            .map(|o| (o.location, o.id))
            .collect()
    }

    #[test]
    fn version_shape_and_root_exclusion() {
        for version in [2, 3] {
            let empty = parse(&json!({
                "lockfileVersion":version,
                "packages":{"":{"hasInstallScript":true,"resolved":"http://example.invalid/x"}},
                "dependencies":{"ignored":{"resolved":"http://example.invalid/legacy"}}
            }))
            .unwrap();
            assert_eq!(empty, Scan::default());
        }
        assert_eq!(scan(json!({})), Scan::default());
        for malformed in [
            json!(null),
            json!({"packages":{}}),
            json!({"lockfileVersion":1,"packages":{}}),
            json!({"lockfileVersion":2.0,"packages":{}}),
            json!({"lockfileVersion":"3","packages":{}}),
            json!({"lockfileVersion":3,"packages":[]}),
            json!({"lockfileVersion":3,"packages":{"node_modules/a":null}}),
            json!({"lockfileVersion":3,"packages":{"node_modules/a":{"resolved":null}}}),
            json!({"lockfileVersion":3,"packages":{"node_modules/a":{"integrity":42}}}),
            json!({"lockfileVersion":3,"packages":{"node_modules/a":{"link":"false"}}}),
            json!({"lockfileVersion":3,"packages":{"node_modules/a":{"inBundle":1}}}),
            json!({"lockfileVersion":3,"packages":{"node_modules/a":{"hasInstallScript":"true"}}}),
        ] {
            assert!(parse(&malformed).is_err());
        }
    }

    #[test]
    fn deterministic_remote_metadata_and_no_source_leakage() {
        let result = scan(json!({
            "node_modules/z-private": {"resolved":"https://credential:secret@example.invalid/z.tgz","integrity":SHA512},
            "node_modules/b-private": {"resolved":"HTTP://example.invalid/b.tgz","integrity":SHA1,"hasInstallScript":true},
            "node_modules/a-private": {"resolved":"https://example.invalid/a.tgz?secret=hidden"},
            "": {"version":"root-private"}
        }));
        assert_eq!(result.inspected, 3);
        assert_eq!(result.unknown, 1);
        assert_eq!(
            ids(&result),
            vec![
                (1, "npm.integrity_missing"),
                (2, "npm.http_source"),
                (2, "npm.install_script"),
                (2, "npm.integrity_sha1"),
            ]
        );
        assert_eq!(result.observations[0].severity, Severity::Medium);
        assert_eq!(result.observations[2].severity, Severity::Info);
        assert_eq!(result.observations[3].severity, Severity::Low);
        let report = format!("{result:?}");
        for hidden in [
            "b-private",
            "z-private",
            "credential",
            "secret",
            "example.invalid",
            "root-private",
            SHA1,
            SHA512,
        ] {
            assert!(!report.contains(hidden));
        }
    }

    #[test]
    fn links_workspace_bundle_git_and_omitted_registry_provenance() {
        let result = scan(json!({
            "":{},
            "node_modules/a": {"link":true,"resolved":"packages/a"},
            "node_modules/b": {"inBundle":true,"resolved":"https://example.invalid/b.tgz"},
            "node_modules/c": {"resolved":"file:../fixtures/c.tgz"},
            "node_modules/d": {"resolved":"git+https://example.invalid/repo#012345"},
            "node_modules/e": {"integrity":SHA512},
            "node_modules/f": {"optional":true},
            "node_modules/g": {"resolved":"git+http://example.invalid/repo#123"},
            "node_modules/h": {"resolved":"github:example/repo#456"},
            "node_modules/i": {"resolved":"C:\\test\\data.tgz"},
            "packages/a":{"version":"1.0.0"}
        }));
        assert_eq!(result.inspected, 10);
        assert_eq!(result.unknown, 10);
        assert_eq!(
            ids(&result),
            vec![
                (1, "npm.link_source"),
                (3, "npm.local_source"),
                (4, "npm.git_source"),
                (7, "npm.git_source"),
                (7, "npm.http_source"),
                (8, "npm.git_source"),
                (9, "npm.local_source"),
                (10, "npm.local_source"),
            ]
        );
    }

    #[test]
    fn integrity_requires_complete_recognized_algorithm_metadata() {
        assert_eq!(classify_integrity(None) as u8, Integrity::Missing as u8);
        for value in [SHA256, SHA384, SHA512] {
            assert!(classify_integrity(Some(value)) == Integrity::StrongMetadata);
        }
        assert!(classify_integrity(Some(SHA1)) == Integrity::Sha1Only);
        assert!(classify_integrity(Some(SHA1.trim_end_matches('='))) == Integrity::Sha1Only);
        assert!(classify_integrity(Some(&format!("{SHA1} {SHA512}"))) == Integrity::StrongMetadata);
        assert!(classify_integrity(Some(&format!("{SHA1}?option"))) == Integrity::Sha1Only);
        for bad in [
            "sha1-short",
            "sha512-invalid",
            "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAB=",
            "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA===",
            "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAA*=",
            "sha3-AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ] {
            assert!(classify_integrity(Some(bad)) == Integrity::Unrecognized);
        }
        assert!(
            classify_integrity(Some(&format!("{SHA1} unknown-algorithm")))
                == Integrity::Unrecognized
        );
        let result = scan(json!({
            "node_modules/a":{"resolved":"https://example.invalid/x","integrity":"sha512-short"},
            "node_modules/b":{"integrity":SHA1},
            "node_modules/c":{"resolved":"https://example.invalid/x","integrity":format!("{SHA1} {SHA512}")},
            "node_modules/d":{"resolved":"registry.npmjs.org","integrity":SHA512},
        }));
        assert_eq!(result.unknown, 3);
        assert_eq!(
            ids(&result),
            vec![(1, "npm.integrity_unrecognized"), (2, "npm.integrity_sha1")]
        );
    }

    #[test]
    fn caps_and_invalid_sources() {
        let too_long = "x".repeat(MAX_FIELD_BYTES + 1);
        let too_long_key = "x".repeat(MAX_LOCATION_BYTES + 1);
        assert!(
            parse(
                &json!({"lockfileVersion":3,"packages":{"node_modules/a":{"resolved":too_long}}})
            )
            .is_err()
        );
        assert!(parse(&json!({"lockfileVersion":3,"packages":{too_long_key:{}}})).is_err());
        let packages = (0..=MAX_RECORDS)
            .map(|n| (format!("node_modules/p{n}"), json!({})))
            .collect::<Map<_, _>>();
        assert!(parse(&json!({"lockfileVersion":3,"packages":packages})).is_err());
        let observation_overflow = (0..=MAX_OBSERVATIONS / 3)
            .map(|n| {
                (
                    format!("node_modules/p{n}"),
                    json!({"resolved":"http://example.invalid/x","hasInstallScript":true}),
                )
            })
            .collect::<Map<_, _>>();
        assert_eq!(
            parse(&json!({"lockfileVersion":3,"packages":observation_overflow})),
            Err("npm lockfile exceeds observation limit")
        );
        let result = scan(json!({
            "node_modules/a":{"resolved":"https://"},
            "node_modules/b":{"resolved":"https:// /x"},
            "node_modules/c":{"resolved":"some-ambiguous-path"},
            "node_modules/d":{"resolved":"http://example.invalid/x","inBundle":true},
            "node_modules/e":{"resolved":"//example.invalid/unc-or-uri"}
        }));
        assert_eq!(result.unknown, 5);
        assert_eq!(ids(&result), vec![(4, "npm.http_source")]);
    }
}
