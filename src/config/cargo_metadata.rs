//! Offline observations from explicitly supplied Cargo metadata format 1.
//! See the Cargo Book's [metadata output contract](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html).
//! In particular source IDs are opaque and may gain new kinds: this parser
//! recognizes a conservative subset of literal source/protocol forms, not
//! every Cargo transport or source replacement. Explicit null sources are
//! legitimate path dependencies/workspace members. A Git fragment is only
//! checked for the shape of a complete object ID; it does not prove that the
//! object exists, the dependency declaration is pinned, or a fetch occurred.
//!
//! The importer never executes Cargo, resolves dependencies, reads manifests,
//! runs build scripts, checks advisories, or contacts a source. No package
//! names, paths, source strings, or revisions are emitted.

use super::{MAX_OBSERVATIONS, MAX_RECORDS, Observation, Scan};
use crate::Severity;
use serde_json::Value;

const MAX_SOURCE_BYTES: usize = 16 * 1024;
const MAX_TARGETS: usize = 100_000;
const MAX_KIND_ENTRIES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Http,
    Https,
    Ssh,
    File,
}

/// Only recognize the literal URL scheme and a minimally present authority
/// or absolute file path. Do not interpret hosts, queries, credentials or URLs
/// as destinations. Cargo source IDs are not a stable URL validation API.
fn transport(url: &str) -> Option<Transport> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme == "file" {
        return (rest.starts_with('/') && rest.len() > 1).then_some(Transport::File);
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    match scheme {
        "http" => Some(Transport::Http),
        "https" => Some(Transport::Https),
        "ssh" => Some(Transport::Ssh),
        _ => None,
    }
}

#[derive(Default)]
struct SourceEvidence {
    known: bool,
    cleartext: bool,
    missing_git_revision: bool,
}

fn exact_git_fragment(url: &str) -> bool {
    let Some((_, fragment)) = url.split_once('#') else {
        return false;
    };
    // Full SHA-1 or SHA-256 object-ID shape. A named ref, abbreviated
    // revision or commit-like query parameter is not the resolved fragment.
    matches!(fragment.len(), 40 | 64)
        && fragment.bytes().all(|b| b.is_ascii_hexdigit())
        && fragment.bytes().any(|b| b != b'0')
}

fn source_evidence(source: Option<&Value>) -> SourceEvidence {
    if source.is_some_and(Value::is_null) {
        return SourceEvidence {
            known: true,
            ..SourceEvidence::default()
        };
    }
    let Some(source) = source.and_then(Value::as_str) else {
        return SourceEvidence::default();
    };
    if source.len() > MAX_SOURCE_BYTES
        || source.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return SourceEvidence::default();
    }
    let Some((kind, url)) = source.split_once('+') else {
        return SourceEvidence::default();
    };
    let Some(protocol) = transport(url) else {
        return SourceEvidence::default();
    };
    match kind {
        "registry" | "sparse"
            if matches!(
                protocol,
                Transport::Http | Transport::Https | Transport::File
            ) =>
        {
            SourceEvidence {
                known: true,
                cleartext: protocol == Transport::Http,
                missing_git_revision: false,
            }
        }
        "git" => SourceEvidence {
            known: true,
            cleartext: protocol == Transport::Http,
            missing_git_revision: !exact_git_fragment(url),
        },
        _ => SourceEvidence::default(),
    }
}

fn build_target(
    targets: Option<&Value>,
    remaining_targets: &mut usize,
) -> Result<(bool, bool), &'static str> {
    let Some(targets) = targets.and_then(Value::as_array) else {
        return Ok((false, false));
    };
    if targets.len() > *remaining_targets {
        return Err("Cargo metadata target limit exceeded");
    }
    *remaining_targets -= targets.len();
    let mut complete = true;
    let mut build = false;
    for target in targets {
        let Some(kinds) = target
            .as_object()
            .and_then(|target| target.get("kind"))
            .and_then(Value::as_array)
        else {
            complete = false;
            continue;
        };
        if kinds.len() > MAX_KIND_ENTRIES {
            return Err("Cargo metadata target kind limit exceeded");
        }
        if kinds.is_empty() {
            complete = false;
        }
        for kind in kinds {
            match kind.as_str() {
                Some("custom-build") => build = true,
                Some(kind) if !kind.is_empty() => (),
                _ => complete = false,
            }
        }
    }
    Ok((complete, build))
}

fn emit(
    scan: &mut Scan,
    id: &'static str,
    severity: Severity,
    detail: &'static str,
    location: usize,
) -> Result<(), &'static str> {
    if scan.observations.len() >= MAX_OBSERVATIONS {
        return Err("Cargo metadata observation limit exceeded");
    }
    scan.observations.push(Observation {
        id,
        severity,
        detail,
        location,
    });
    Ok(())
}

/// Inspect each package record in input order. Unknown counts packages once
/// when source identity, a recognized Git source's full fragment, or the
/// target list cannot be assessed. Unknown source forms do not imply an
/// unpinned Git dependency. A declared custom-build target produces one
/// informational observation per package, not an execution or malware claim.
pub fn parse(value: &Value) -> Result<Scan, &'static str> {
    let root = value
        .as_object()
        .ok_or("Cargo metadata must be an object")?;
    if root.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("Cargo metadata requires format version 1");
    }
    let packages = root
        .get("packages")
        .and_then(Value::as_array)
        .ok_or("Cargo metadata requires a packages array")?;
    if packages.len() > MAX_RECORDS {
        return Err("Cargo metadata package limit exceeded");
    }

    let mut scan = Scan::default();
    let mut remaining_targets = MAX_TARGETS;
    for (index, package) in packages.iter().enumerate() {
        let location = index + 1;
        let package = package
            .as_object()
            .ok_or("Cargo metadata package must be an object")?;
        scan.inspected += 1;
        let source = source_evidence(package.get("source"));
        let (target_complete, custom_build) =
            build_target(package.get("targets"), &mut remaining_targets)?;
        if !source.known || source.missing_git_revision || !target_complete {
            scan.unknown += 1;
        }
        if source.cleartext {
            emit(
                &mut scan,
                "cargo.cleartext-source",
                Severity::Medium,
                "The reported source ID uses an explicit HTTP scheme. Review the dependency source and transport policy; no retrieval was verified.",
                location,
            )?;
        }
        if source.missing_git_revision {
            emit(
                &mut scan,
                "cargo.git-revision-unknown",
                Severity::Low,
                "The recognized Git source lacks a full commit-ID fragment in supplied metadata. The resolved revision is unverified; this does not establish an unpinned manifest.",
                location,
            )?;
        }
        if custom_build {
            emit(
                &mut scan,
                "cargo.build-script",
                Severity::Info,
                "The package advertises a custom-build target. Build scripts are a normal Cargo capability; their behavior and execution were not assessed.",
                location,
            )?;
        }
    }
    Ok(scan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn metadata(packages: Vec<Value>) -> Value {
        json!({"version":1,"packages":packages})
    }
    fn package(source: Value, targets: Value) -> Value {
        json!({"name":"sensitive-marker","manifest_path":"sensitive-marker","source":source,"targets":targets})
    }

    #[test]
    fn workspace_path_sources_and_resolved_git_provenance_are_recognized() {
        let scan = parse(&metadata(vec![
            package(Value::Null, json!([{"kind":["lib"]}])),
            package(Value::Null, json!([{"kind":["bin"]}])),
            package(json!("registry+https://example.invalid/index"), json!([])),
            package(json!("sparse+https://example.invalid/index/"), json!([])),
            package(json!("registry+file:///local/index"), json!([])),
            package(
                json!(format!(
                    "git+https://example.invalid/repo?branch=main#{}",
                    "a".repeat(40)
                )),
                json!([]),
            ),
            package(
                json!(format!(
                    "git+ssh://git@example.invalid/repo#{}",
                    "f".repeat(64)
                )),
                json!([]),
            ),
            package(
                json!(format!("git+file:///local/repo#{}", "1".repeat(40))),
                json!([]),
            ),
        ]))
        .unwrap();
        assert_eq!((scan.inspected, scan.unknown), (8, 0));
        assert!(scan.observations.is_empty());
    }

    #[test]
    fn cleartext_and_build_observations_are_once_per_package() {
        let scan = parse(&metadata(vec![
            package(Value::Null, json!([])),
            package(
                json!("registry+http://example.invalid"),
                json!([{"kind":["custom-build"]},{"kind":["custom-build","bin"]}]),
            ),
            package(json!("sparse+http://example.invalid/"), json!([])),
            package(
                json!(format!(
                    "git+http://example.invalid/repo#{}",
                    "a".repeat(40)
                )),
                json!([]),
            ),
        ]))
        .unwrap();
        assert_eq!((scan.inspected, scan.unknown), (4, 0));
        let evidence: Vec<_> = scan
            .observations
            .iter()
            .map(|o| (o.id, o.severity, o.location))
            .collect();
        assert_eq!(
            evidence,
            [
                ("cargo.cleartext-source", Severity::Medium, 2),
                ("cargo.build-script", Severity::Info, 2),
                ("cargo.cleartext-source", Severity::Medium, 3),
                ("cargo.cleartext-source", Severity::Medium, 4),
            ]
        );
        assert!(scan.observations.iter().all(
            |o| !o.detail.contains("example.invalid") && !o.detail.contains("sensitive-marker")
        ));
    }

    #[test]
    fn git_query_short_fragments_and_unsupported_shapes_do_not_imply_a_pin() {
        let scan = parse(&metadata(vec![
            package(
                json!(format!(
                    "git+https://example.invalid/repo?rev={}",
                    "b".repeat(40)
                )),
                json!([]),
            ),
            package(json!("git+https://example.invalid/repo#abcdef"), json!([])),
            package(
                json!(format!(
                    "git+https://example.invalid/repo#{}",
                    "0".repeat(40)
                )),
                json!([]),
            ),
            package(json!("git+opaque-source"), json!([])),
            package(json!("registry+https://"), json!([])),
            package(json!("future+https://example.invalid"), json!([])),
            package(json!("path+file:///local/source"), json!([])),
        ]))
        .unwrap();
        assert_eq!((scan.inspected, scan.unknown), (7, 7));
        assert_eq!(scan.observations.len(), 3);
        for (index, observation) in scan.observations.iter().enumerate() {
            assert_eq!(observation.id, "cargo.git-revision-unknown");
            assert_eq!(observation.severity, Severity::Low);
            assert_eq!(observation.location, index + 1);
        }
    }

    #[test]
    fn incomplete_target_or_source_evidence_remains_unknown() {
        let scan = parse(&metadata(vec![
            json!({"source":null}),
            json!({"targets":[]}),
            package(json!(false), json!([{"kind":["custom-build",null]}])),
            package(json!("git+https://example.invalid"), json!([{"kind":null}])),
        ]))
        .unwrap();
        assert_eq!((scan.inspected, scan.unknown), (4, 4));
        assert_eq!(
            scan.observations
                .iter()
                .map(|o| (o.id, o.location))
                .collect::<Vec<_>>(),
            [("cargo.build-script", 3), ("cargo.git-revision-unknown", 4)]
        );
    }

    #[test]
    fn strict_version_package_structure_and_limits() {
        for malformed in [
            json!([]),
            json!({"packages":[]}),
            json!({"version":"1","packages":[]}),
            json!({"version":1.0,"packages":[]}),
            json!({"version":2,"packages":[]}),
            json!({"version":1}),
            json!({"version":1,"packages":{}}),
            metadata(vec![Value::Null]),
        ] {
            assert!(parse(&malformed).is_err());
        }
        let empty = parse(&metadata(Vec::new())).unwrap();
        assert_eq!(empty.inspected, 0);
        let record = package(Value::Null, json!([]));
        let at_limit = parse(&metadata(vec![record.clone(); MAX_RECORDS])).unwrap();
        assert_eq!(at_limit.inspected, MAX_RECORDS);
        assert!(parse(&metadata(vec![record; MAX_RECORDS + 1])).is_err());
        assert!(
            parse(&metadata(vec![package(
                Value::Null,
                json!(vec![json!({"kind":["lib"]}); MAX_TARGETS + 1])
            )]))
            .is_err()
        );
        assert!(
            parse(&metadata(vec![package(
                Value::Null,
                json!([{"kind":vec!["lib";MAX_KIND_ENTRIES+1]}])
            )]))
            .is_err()
        );
    }
}
