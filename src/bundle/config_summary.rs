//! Strict projection of completed configuration-review v1 exports. A summary
//! retains only the known format and canonical counts of known diagnostic
//! IDs/severities. It cannot verify the supplied report against its original
//! configuration, the runtime, or a particular deployment.
use super::{Count, Summary};
use crate::config::{Format, MAX_CONFIG_BYTES};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const MAX_RECORDS: usize = 50_000;
const MAX_OBSERVATIONS: usize = 100_000;
const MAX_DETAIL_BYTES: usize = 4096;

type Rule = (&'static str, &'static str);

const DOCKERFILE: &[Rule] = &[
    ("dockerfile.add-plain-http", "medium"),
    ("dockerfile.add-source-unknown", "info"),
    ("dockerfile.add-unverified-remote", "low"),
    ("dockerfile.base-unpinned", "low"),
    ("dockerfile.base-variable-unknown", "info"),
    ("dockerfile.root-user", "medium"),
    ("dockerfile.user-inherited-unknown", "info"),
    ("dockerfile.user-variable-unknown", "info"),
];

const KUBERNETES: &[Rule] = &[
    ("kubernetes.host-ipc", "medium"),
    ("kubernetes.host-network", "medium"),
    ("kubernetes.host-path", "high"),
    ("kubernetes.host-pid", "high"),
    ("kubernetes.image-unpinned", "low"),
    ("kubernetes.non-root-disabled", "low"),
    ("kubernetes.privilege-escalation", "medium"),
    ("kubernetes.privileged", "high"),
    ("kubernetes.root-filesystem-writable", "low"),
    ("kubernetes.root-user", "medium"),
    ("kubernetes.seccomp-unconfined", "medium"),
];

const NPM: &[Rule] = &[
    ("npm.git_source", "info"),
    ("npm.http_source", "medium"),
    ("npm.install_script", "info"),
    ("npm.integrity_missing", "medium"),
    ("npm.integrity_sha1", "low"),
    ("npm.integrity_unrecognized", "info"),
    ("npm.link_source", "info"),
    ("npm.local_source", "info"),
];

const CARGO: &[Rule] = &[
    ("cargo.build-script", "info"),
    ("cargo.cleartext-source", "medium"),
    ("cargo.git-revision-unknown", "low"),
];

fn format(name: &str) -> Result<Format, &'static str> {
    Format::ALL
        .into_iter()
        .find(|f| f.name() == name)
        .ok_or("unsupported configuration report format")
}

fn rules(format: Format) -> &'static [Rule] {
    match format {
        Format::Dockerfile => DOCKERFILE,
        Format::Kubernetes => KUBERNETES,
        Format::NpmLock => NPM,
        Format::CargoMetadata => CARGO,
    }
}

fn object<'a>(value: &'a Value, expected: &[&str]) -> Result<&'a Map<String, Value>, &'static str> {
    let value = value
        .as_object()
        .ok_or("configuration report must contain objects")?;
    if value.len() != expected.len() || !expected.iter().all(|key| value.contains_key(*key)) {
        return Err("invalid configuration report fields");
    }
    Ok(value)
}

fn bounded_integer(value: &Value, max: usize) -> Result<usize, &'static str> {
    value
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&v| v <= max)
        .ok_or("invalid configuration report count or location")
}

fn is_workload_level(id: &str) -> bool {
    matches!(
        id,
        "kubernetes.host-ipc" | "kubernetes.host-network" | "kubernetes.host-pid"
    )
}

// These are producer invariants, not inference of new security findings.
// Physical Dockerfile line numbers need not be <= logical instruction count;
// Kubernetes locations include unsupported workload list entries.
fn max_location(format: Format, inspected: usize, unknown: usize) -> usize {
    match format {
        Format::Dockerfile => MAX_CONFIG_BYTES,
        Format::Kubernetes => (inspected + unknown).min(MAX_RECORDS),
        Format::NpmLock | Format::CargoMetadata => inspected,
    }
}

fn row_compatible(format: Format, mask: u16) -> bool {
    let mut ids = rules(format)
        .iter()
        .enumerate()
        .filter_map(|(i, (id, _))| (mask & (1u16 << i) != 0).then_some(*id));
    match format {
        Format::Dockerfile => {
            let from = ids
                .clone()
                .filter(|id| id.starts_with("dockerfile.base-"))
                .count();
            let from_group = from != 0
                || ids
                    .clone()
                    .any(|id| id == "dockerfile.user-inherited-unknown");
            let add_group = ids.clone().any(|id| id.starts_with("dockerfile.add-"));
            let user = ids
                .filter(|id| {
                    matches!(
                        *id,
                        "dockerfile.root-user" | "dockerfile.user-variable-unknown"
                    )
                })
                .count();
            from <= 1
                && user <= 1
                && usize::from(from_group) + usize::from(add_group) + usize::from(user != 0) <= 1
        }
        Format::NpmLock => {
            let exclusive = ids
                .clone()
                .filter(|id| {
                    id.starts_with("npm.integrity_")
                        || matches!(
                            *id,
                            "npm.link_source" | "npm.local_source" | "npm.git_source"
                        )
                })
                .count();
            let link_or_local = ids
                .clone()
                .any(|id| matches!(id, "npm.link_source" | "npm.local_source"));
            exclusive <= 1 && !(link_or_local && ids.any(|id| id == "npm.http_source"))
        }
        Format::Kubernetes | Format::CargoMetadata => true,
    }
}

pub(super) fn parse(value: &Value) -> Result<Summary, &'static str> {
    let root = object(value, &["schema", "format", "scan"])?;
    if root["schema"].as_u64() != Some(1) {
        return Err("unsupported configuration report schema");
    }
    let format = format(
        root["format"]
            .as_str()
            .ok_or("invalid configuration report format")?,
    )?;
    let scan = object(&root["scan"], &["inspected", "unknown", "observations"])?;
    let inspected = bounded_integer(&scan["inspected"], MAX_RECORDS)?;
    let unknown = bounded_integer(&scan["unknown"], MAX_OBSERVATIONS)?;
    let observations = scan["observations"]
        .as_array()
        .filter(|observations| observations.len() <= MAX_OBSERVATIONS)
        .ok_or("invalid or oversized configuration observation list")?;
    let known = rules(format);
    let mut counts = BTreeMap::<Rule, usize>::new();
    let mut rows = BTreeMap::<usize, u16>::new();
    for value in observations {
        let o = object(value, &["id", "severity", "detail", "location"])?;
        let id = o["id"]
            .as_str()
            .ok_or("invalid configuration observation ID")?;
        let severity = o["severity"]
            .as_str()
            .ok_or("invalid configuration observation severity")?;
        let (index, &rule) = known
            .iter()
            .enumerate()
            .find(|(_, rule)| **rule == (id, severity))
            .ok_or("unknown configuration observation ID or severity")?;
        // Never copy the caller-supplied diagnostic text into the bundle.
        if !o["detail"]
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= MAX_DETAIL_BYTES)
        {
            return Err("invalid configuration observation detail");
        }
        let location = bounded_integer(&o["location"], max_location(format, inspected, unknown))?;
        if location == 0 {
            return Err("configuration observation locations must be one-based");
        }
        let mask = rows.entry(location).or_default();
        let flag = 1u16 << index;
        // A Kubernetes workload can have multiple containers with the same
        // rule at the same manifest location; only workload-level controls
        // are unique there. All other producers emit per-rule per-row.
        if *mask & flag != 0 && (format != Format::Kubernetes || is_workload_level(rule.0)) {
            return Err("duplicate configuration observation for record");
        }
        *mask |= flag;
        *counts.entry(rule).or_default() += 1;
    }
    if rows.len() > inspected || rows.values().any(|&mask| !row_compatible(format, mask)) {
        return Err("configuration observation locations contradict inspected records");
    }
    let result = Summary {
        format: format.name().to_owned(),
        inspected,
        unknown,
        parse_complete: true,
        counts: counts
            .into_iter()
            .map(|((id, severity), count)| Count {
                id: id.to_owned(),
                severity: severity.to_owned(),
                count,
            })
            .collect(),
    };
    validate_summary(&result)?;
    Ok(result)
}

pub(super) fn validate_summary(summary: &Summary) -> Result<(), &'static str> {
    let format = format(&summary.format)?;
    let known = rules(format);
    if !summary.parse_complete
        || summary.inspected > MAX_RECORDS
        || summary.unknown > MAX_OBSERVATIONS
        || summary.counts.len() > known.len()
    {
        return Err("invalid configuration summary coverage or count limit");
    }
    let mut previous: Option<&str> = None;
    let mut total = 0usize;
    for count in &summary.counts {
        if count.count == 0
            || count.count > MAX_OBSERVATIONS
            || previous.is_some_and(|prev| prev >= count.id.as_str())
            || !known.contains(&(count.id.as_str(), count.severity.as_str()))
        {
            return Err("invalid or noncanonical configuration summary count");
        }
        total += count.count;
        if total > MAX_OBSERVATIONS {
            return Err("configuration summary exceeds observation limit");
        }
        previous = Some(&count.id);
    }
    let count = |id: &str| {
        summary
            .counts
            .iter()
            .find(|c| c.id == id)
            .map_or(0, |c| c.count)
    };
    let inspected = summary.inspected;
    let unknown = summary.unknown;
    if format != Format::Kubernetes && summary.counts.iter().any(|c| c.count > inspected) {
        return Err("configuration summary rule count exceeds inspected records");
    }
    let valid = match format {
        Format::Dockerfile => {
            let base =
                count("dockerfile.base-unpinned") + count("dockerfile.base-variable-unknown");
            let add = count("dockerfile.add-plain-http")
                .max(count("dockerfile.add-unverified-remote"))
                .max(count("dockerfile.add-source-unknown"));
            let explicit_user =
                count("dockerfile.root-user") + count("dockerfile.user-variable-unknown");
            let inherited_user = count("dockerfile.user-inherited-unknown");
            let unknown_labels = count("dockerfile.base-variable-unknown")
                + count("dockerfile.add-source-unknown")
                + inherited_user
                + count("dockerfile.user-variable-unknown");
            // At least one FROM, and only the final effective USER is assessed.
            inspected > 0
                && explicit_user + inherited_user <= 1
                && base.max(1) + add + explicit_user <= inspected
                && unknown == unknown_labels
        }
        Format::Kubernetes => {
            // The producer budget charges each manifest and each selected
            // nested record. Unknown can include unsupported manifests and
            // containers with missing root controls or unsupported explicit
            // seccomp types; it is not an observation count and may exceed
            // the workload count.
            let most_container_observations = summary
                .counts
                .iter()
                .filter(|c| !is_workload_level(&c.id))
                .map(|c| c.count)
                .max()
                .unwrap_or(0);
            let host_counts_valid = summary
                .counts
                .iter()
                .filter(|c| is_workload_level(&c.id))
                .all(|c| c.count <= inspected);
            host_counts_valid
                && (inspected != 0 || total == 0)
                && inspected + unknown.max(inspected).max(most_container_observations)
                    <= MAX_RECORDS
        }
        Format::NpmLock => {
            let implied_unknown = count("npm.link_source")
                + count("npm.local_source")
                + count("npm.git_source")
                + count("npm.integrity_missing")
                + count("npm.integrity_unrecognized");
            unknown <= inspected
                && implied_unknown <= unknown
                && implied_unknown + count("npm.integrity_sha1") <= inspected
                && count("npm.link_source") + count("npm.local_source") + count("npm.http_source")
                    <= inspected
                && total <= 3 * inspected
        }
        Format::CargoMetadata => {
            unknown <= inspected && count("cargo.git-revision-unknown") <= unknown
        }
    };
    if !valid {
        return Err("configuration summary counters contradict producer coverage");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn generated(format: Format, input: &str) -> Value {
        serde_json::to_value(crate::config::parse(format, input).unwrap()).unwrap()
    }

    fn observation(id: &str, severity: &str, location: usize) -> Value {
        json!({"id":id,"severity":severity,"detail":"PRIVATE-DIAGNOSTIC-TEXT","location":location})
    }

    fn report(format: &str, inspected: usize, unknown: usize, observations: Vec<Value>) -> Value {
        json!({"schema":1,"format":format,"scan":{"inspected":inspected,"unknown":unknown,"observations":observations}})
    }

    #[test]
    fn accepts_real_four_format_exports_and_retains_only_normalized_fields() {
        let inputs = [
            (Format::Dockerfile, "# comment\n\nFROM sample:1\nADD http://example.invalid/x /tmp/x\nUSER 0\n".to_owned()),
            (Format::Kubernetes, json!({
                "apiVersion":"v1","kind":"List","items":[
                    {"apiVersion":"v1","kind":"Service"},
                    {"apiVersion":"v1","kind":"Pod","spec":{
                        "hostNetwork":true,
                        "containers":[{"image":"sample:1"},{"image":"sample:1"}]
                    }}
                ]
            }).to_string()),
            (Format::NpmLock,json!({"lockfileVersion":3,"packages":{
                "":{"version":"1.0.0"},
                "node_modules/private":{"resolved":"http://example.invalid/private","hasInstallScript":true}
            }}).to_string()),
            (Format::CargoMetadata,json!({"version":1,"packages":[{
                "source":"git+http://example.invalid/private#short","targets":[{"kind":["custom-build"]}]
            }]}).to_string()),
        ];
        for (format, input) in inputs {
            let mut export = generated(format, &input);
            // Diagnostic display text is neither trusted nor part of the summary.
            for o in export["scan"]["observations"].as_array_mut().unwrap() {
                o["detail"] = json!("PRIVATE-DIAGNOSTIC-TEXT");
            }
            let summary = parse(&export).unwrap();
            assert!(validate_summary(&summary).is_ok());
            assert_eq!(summary.format, format.name());
            assert!(summary.parse_complete);
            assert_eq!(
                summary.counts.iter().map(|c| c.count).sum::<usize>(),
                export["scan"]["observations"].as_array().unwrap().len()
            );
            let output = serde_json::to_string(&summary).unwrap();
            for hidden in [
                "PRIVATE-DIAGNOSTIC-TEXT",
                "example.invalid",
                "node_modules/private",
                "location",
            ] {
                assert!(!output.contains(hidden));
            }
        }
    }

    #[test]
    fn new_isolation_observations_roundtrip_and_keep_workload_uniqueness() {
        let input = json!({"apiVersion":"v1","kind":"Pod","spec":{
            "hostIPC":true,
            "securityContext":{"runAsUser":1000,"runAsNonRoot":true,"seccompProfile":{"type":"Unconfined"}},
            "containers":[{"securityContext":{"readOnlyRootFilesystem":false}},{}]
        }});
        let export = generated(Format::Kubernetes, &input.to_string());
        let summary = parse(&export).unwrap();
        assert_eq!(summary.counts.len(), 3);
        assert_eq!(summary.counts.iter().map(|c| c.count).sum::<usize>(), 4);
        let duplicate = report(
            "kubernetes",
            1,
            0,
            vec![
                observation("kubernetes.host-ipc", "medium", 1),
                observation("kubernetes.host-ipc", "medium", 1),
            ],
        );
        assert!(parse(&duplicate).is_err());
    }

    #[test]
    fn location_and_uncertainty_are_format_specific() {
        let docker = report(
            "dockerfile",
            1,
            1,
            vec![
                observation("dockerfile.base-unpinned", "low", 32),
                observation("dockerfile.user-inherited-unknown", "info", 32),
            ],
        );
        assert_eq!(parse(&docker).unwrap().unknown, 1);
        let kubernetes = report(
            "kubernetes",
            1,
            3,
            vec![
                observation("kubernetes.image-unpinned", "low", 2),
                observation("kubernetes.image-unpinned", "low", 2),
            ],
        );
        let summary = parse(&kubernetes).unwrap();
        assert_eq!(
            (summary.inspected, summary.unknown, summary.counts[0].count),
            (1, 3, 2)
        );
        for malformed in [
            report(
                "dockerfile",
                1,
                1,
                vec![observation(
                    "dockerfile.user-inherited-unknown",
                    "info",
                    MAX_CONFIG_BYTES + 1,
                )],
            ),
            report(
                "npm-lock",
                1,
                1,
                vec![observation("npm.local_source", "info", 2)],
            ),
            report(
                "cargo-metadata",
                1,
                0,
                vec![observation("cargo.build-script", "info", 0)],
            ),
            report(
                "kubernetes",
                1,
                0,
                vec![observation("kubernetes.host-network", "medium", 2)],
            ),
            report(
                "kubernetes",
                1,
                0,
                vec![
                    observation("kubernetes.host-network", "medium", 1),
                    observation("kubernetes.host-network", "medium", 1),
                ],
            ),
            report(
                "kubernetes",
                1,
                1,
                vec![
                    observation("kubernetes.image-unpinned", "low", 1),
                    observation("kubernetes.image-unpinned", "low", 2),
                ],
            ),
            report(
                "npm-lock",
                2,
                2,
                vec![
                    observation("npm.local_source", "info", 1),
                    observation("npm.git_source", "info", 1),
                ],
            ),
            report(
                "dockerfile",
                2,
                1,
                vec![
                    observation("dockerfile.user-inherited-unknown", "info", 1),
                    observation("dockerfile.add-plain-http", "medium", 1),
                ],
            ),
        ] {
            assert!(parse(&malformed).is_err());
        }
    }

    #[test]
    fn exact_shape_and_known_rule_severity_registry() {
        let valid = report(
            "npm-lock",
            1,
            0,
            vec![observation("npm.install_script", "info", 1)],
        );
        assert!(parse(&valid).is_ok());
        let mut malformed = valid.clone();
        malformed["schema"] = json!(1.0);
        assert!(parse(&malformed).is_err());
        let mut malformed = valid.clone();
        malformed["scan"]["observations"][0]["unknown"] = json!("PRIVATE");
        assert!(parse(&malformed).is_err());
        let mut malformed = valid.clone();
        malformed["scan"]["inspected"] = json!(1.5);
        assert!(parse(&malformed).is_err());
        let mut malformed = valid.clone();
        malformed["scan"]["observations"][0]["detail"] = json!({"raw":"PRIVATE"});
        assert!(parse(&malformed).is_err());
        let mut malformed = valid.clone();
        malformed["scan"]["observations"][0]["detail"] = json!("x".repeat(MAX_DETAIL_BYTES + 1));
        assert!(parse(&malformed).is_err());
        for malformed in [
            report(
                "npm-lock",
                1,
                0,
                vec![observation("npm.install_script", "high", 1)],
            ),
            report(
                "npm-lock",
                1,
                0,
                vec![observation("cargo.build-script", "info", 1)],
            ),
            report(
                "npm-lock",
                1,
                0,
                vec![observation("PRIVATE-UNRECOGNIZED", "info", 1)],
            ),
            report(
                "npm-lock",
                1,
                0,
                vec![
                    observation("npm.install_script", "info", 1),
                    observation("npm.install_script", "info", 1),
                ],
            ),
        ] {
            let error = parse(&malformed).unwrap_err();
            assert!(!error.contains("PRIVATE"));
        }
    }

    #[test]
    fn normalized_summary_rejects_counter_forgery_without_confusing_unknown_with_findings() {
        let empty_uncertain = parse(&report("kubernetes", 0, 4, vec![])).unwrap();
        assert!(empty_uncertain.counts.is_empty());
        assert_eq!(empty_uncertain.unknown, 4);
        assert!(parse(&report("kubernetes", 1, 4, vec![])).is_ok());
        let original = parse(&report(
            "npm-lock",
            1,
            1,
            vec![
                observation("npm.install_script", "info", 1),
                observation("npm.integrity_missing", "medium", 1),
            ],
        ))
        .unwrap();
        assert_eq!(
            original
                .counts
                .iter()
                .map(|c| c.id.as_str())
                .collect::<Vec<_>>(),
            ["npm.install_script", "npm.integrity_missing"]
        );
        for altered in [
            Summary {
                parse_complete: false,
                ..original.clone()
            },
            Summary {
                unknown: 0,
                ..original.clone()
            },
            Summary {
                inspected: 0,
                ..original.clone()
            },
            Summary {
                inspected: MAX_RECORDS + 1,
                ..original.clone()
            },
            Summary {
                unknown: MAX_OBSERVATIONS + 1,
                ..original.clone()
            },
            Summary {
                counts: vec![Count {
                    id: "npm.install_script".into(),
                    severity: "info".into(),
                    count: 0,
                }],
                ..original.clone()
            },
            Summary {
                counts: vec![Count {
                    id: "npm.install_script".into(),
                    severity: "info".into(),
                    count: usize::MAX,
                }],
                ..original.clone()
            },
            Summary {
                counts: original.counts.iter().rev().cloned().collect(),
                ..original.clone()
            },
            Summary {
                counts: vec![original.counts[0].clone(), original.counts[0].clone()],
                ..original.clone()
            },
        ] {
            assert!(validate_summary(&altered).is_err());
        }
        assert!(
            parse(&report(
                "dockerfile",
                1,
                0,
                vec![observation("dockerfile.user-inherited-unknown", "info", 1)]
            ))
            .is_err()
        );
        assert!(
            parse(&report(
                "cargo-metadata",
                1,
                0,
                vec![observation("cargo.git-revision-unknown", "low", 1)]
            ))
            .is_err()
        );
        assert!(parse(&report("kubernetes", MAX_RECORDS, 0, vec![])).is_err());
    }
}
