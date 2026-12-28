//! Offline projection of explicitly supplied Kubernetes JSON workloads.
//!
//! Supported stable API kinds: v1 Pod/ReplicationController, apps/v1
//! Deployment/ReplicaSet/StatefulSet/DaemonSet, batch/v1 Job/CronJob,
//! and one flat v1 List of typed objects. Unsupported kinds/versions are
//! uncertainty events, not recursively interpreted as workloads. This is
//! not API schema validation, admission simulation, or an assessment of
//! the running cluster. No kubectl, deployment, discovery, network, or
//! filesystem access is performed.
//!
//! Official Kubernetes references:
//! https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/
//! https://kubernetes.io/docs/tasks/configure-pod-container/security-context/
//! https://kubernetes.io/docs/concepts/security/pod-security-standards/
//! https://kubernetes.io/docs/concepts/workloads/pods/
//! https://kubernetes.io/docs/concepts/containers/images/

use super::{MAX_OBSERVATIONS, MAX_RECORDS, Observation, Scan};
use crate::Severity;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const MAX_TEXT_BYTES: usize = 4096;

type Object = Map<String, Value>;

#[derive(Default)]
struct Budget {
    records: usize,
}

impl Budget {
    fn charge(&mut self, count: usize) -> Result<(), &'static str> {
        self.records = self
            .records
            .checked_add(count)
            .filter(|&n| n <= MAX_RECORDS)
            .ok_or("Kubernetes manifest record limit exceeded")?;
        Ok(())
    }
}

fn object(value: &Value) -> Result<&Object, &'static str> {
    value
        .as_object()
        .ok_or("Kubernetes manifest entry must be an object")
}

fn optional_object<'a>(parent: &'a Object, key: &str) -> Result<Option<&'a Object>, &'static str> {
    match parent.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(value)) => Ok(Some(value)),
        _ => Err("Kubernetes selected object field has an invalid shape"),
    }
}

// Only the explicitly declared profile type is inspected. A reference to a
// profile does not establish that the node can load it or what it contains.
fn seccomp_type(context: Option<&Object>) -> Result<Option<&str>, &'static str> {
    let Some(context) = context else {
        return Ok(None);
    };
    optional_object(context, "seccompProfile")?
        .map(|profile| required_text(profile, "type", 128))
        .transpose()
}

fn optional_array<'a>(parent: &'a Object, key: &str) -> Result<&'a [Value], &'static str> {
    match parent.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(values)) => Ok(values),
        _ => Err("Kubernetes selected array field has an invalid shape"),
    }
}

fn required_text<'a>(
    parent: &'a Object,
    key: &str,
    max_bytes: usize,
) -> Result<&'a str, &'static str> {
    parent
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| {
            !value.trim().is_empty()
                && value.len() <= max_bytes
                && !value.chars().any(char::is_control)
        })
        .ok_or("Kubernetes selected string field is invalid or missing")
}

fn optional_bool(parent: &Object, key: &str) -> Result<Option<bool>, &'static str> {
    match parent.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        _ => Err("Kubernetes security boolean field has an invalid type"),
    }
}

fn path<'a>(mut parent: &'a Object, keys: &[&str]) -> Result<&'a Object, &'static str> {
    for key in keys {
        parent = optional_object(parent, key)?
            .ok_or("Kubernetes supported workload is missing its Pod specification")?;
    }
    Ok(parent)
}

fn pod_spec<'a>(
    manifest: &'a Object,
    api_version: &str,
    kind: &str,
) -> Result<Option<&'a Object>, &'static str> {
    let keys: &[&str] = match (api_version, kind) {
        ("v1", "Pod") => &["spec"],
        ("v1", "ReplicationController")
        | ("apps/v1", "Deployment" | "ReplicaSet" | "StatefulSet" | "DaemonSet")
        | ("batch/v1", "Job") => &["spec", "template", "spec"],
        ("batch/v1", "CronJob") => &["spec", "jobTemplate", "spec", "template", "spec"],
        _ => return Ok(None),
    };
    path(manifest, keys).map(Some)
}

#[derive(Clone, Copy, Default)]
struct RootControls {
    uid: Option<i64>,
    require_non_root: Option<bool>,
}

impl RootControls {
    fn parse(context: Option<&Object>) -> Result<Self, &'static str> {
        let Some(context) = context else {
            return Ok(Self::default());
        };
        let uid = match context.get("runAsUser") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_i64()
                    .filter(|&n| n >= 0)
                    .ok_or("Kubernetes runAsUser must be a nonnegative integer")?,
            ),
        };
        Ok(Self {
            uid,
            require_non_root: optional_bool(context, "runAsNonRoot")?,
        })
    }

    fn inherit(self, pod: Self) -> Self {
        // A container SecurityContext takes precedence over PodSecurityContext
        // independently for each overlapping field. Explicit false and UID 0
        // are overrides, not values to be replaced by the Pod's defaults.
        Self {
            uid: self.uid.or(pod.uid),
            require_non_root: self.require_non_root.or(pod.require_non_root),
        }
    }

    fn missing(self) -> bool {
        self.uid.is_none() || self.require_non_root.is_none()
    }
}

fn volume_name(object: &Object) -> Result<&str, &'static str> {
    let name = required_text(object, "name", 63)?;
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || name.starts_with('-')
        || name.ends_with('-')
    {
        return Err("Kubernetes volume reference is not a valid name");
    }
    Ok(name)
}

fn volumes<'a>(
    spec: &'a Object,
    budget: &mut Budget,
) -> Result<BTreeMap<&'a str, bool>, &'static str> {
    let volumes = optional_array(spec, "volumes")?;
    budget.charge(volumes.len())?;
    let mut by_name = BTreeMap::new();
    for volume in volumes {
        let volume = object(volume)?;
        let name = volume_name(volume)?;
        let host_path = optional_object(volume, "hostPath")?;
        if let Some(host_path) = host_path {
            // Validate only the required path shape and never retain,
            // resolve, open, or return the supplied path.
            required_text(host_path, "path", MAX_TEXT_BYTES)?;
        }
        if by_name.insert(name, host_path.is_some()).is_some() {
            return Err("Kubernetes Pod specification has duplicate volume names");
        }
    }
    Ok(by_name)
}

fn uses_host_path(
    container: &Object,
    volumes: &BTreeMap<&str, bool>,
    budget: &mut Budget,
) -> Result<bool, &'static str> {
    let mut referenced = false;
    for (field, destination) in [
        ("volumeMounts", "mountPath"),
        ("volumeDevices", "devicePath"),
    ] {
        let mounts = optional_array(container, field)?;
        budget.charge(mounts.len())?;
        for mount in mounts {
            let mount = object(mount)?;
            let name = volume_name(mount)?;
            required_text(mount, destination, MAX_TEXT_BYTES)?;
            // StatefulSets can supply volumes via volumeClaimTemplates
            // rather than explicitly listing them in the Pod template.
            // An unmatched supplied reference is not evidence of hostPath.
            // This projection does not attempt to validate all volume sources.
            referenced |= volumes.get(name).copied().unwrap_or(false);
        }
    }
    Ok(referenced)
}

fn lacks_image_digest(container: &Object) -> Result<bool, &'static str> {
    let image = match container.get("image") {
        None | Some(Value::Null) => return Ok(false),
        Some(Value::String(image)) => image,
        _ => return Err("Kubernetes container image field has an invalid type"),
    };
    // Report only a recognized explicit image-reference spelling with no
    // digest separator. Do not equate any present @ value to a verified
    // digest, parse arbitrary templates, resolve tags, or inspect a registry.
    // The string is never copied into output.
    Ok(!image.is_empty()
        && image.len() <= MAX_TEXT_BYTES
        && image
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-:/[]".contains(&b))
        && image
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'[')
        && image
            .as_bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
        && !image.contains("://")
        && !image.split('/').any(str::is_empty))
}

fn observe(
    scan: &mut Scan,
    location: usize,
    id: &'static str,
    severity: Severity,
    detail: &'static str,
) -> Result<(), &'static str> {
    if scan.observations.len() == MAX_OBSERVATIONS {
        return Err("Kubernetes observation limit exceeded");
    }
    scan.observations.push(Observation {
        id,
        severity,
        detail,
        location,
    });
    Ok(())
}

fn inspect_pod(
    spec: &Object,
    location: usize,
    scan: &mut Scan,
    budget: &mut Budget,
) -> Result<(), &'static str> {
    let pod_context = optional_object(spec, "securityContext")?;
    let pod_controls = RootControls::parse(pod_context)?;
    let pod_seccomp = seccomp_type(pod_context)?;
    let host_network = optional_bool(spec, "hostNetwork")?;
    let host_pid = optional_bool(spec, "hostPID")?;
    let host_ipc = optional_bool(spec, "hostIPC")?;
    let by_name = volumes(spec, budget)?;
    let containers = spec
        .get("containers")
        .and_then(Value::as_array)
        .filter(|values| !values.is_empty())
        .ok_or("Kubernetes Pod specification requires a nonempty containers array")?;

    if host_network == Some(true) {
        observe(
            scan,
            location,
            "kubernetes.host-network",
            Severity::Medium,
            "Pod specification explicitly requests the host network namespace; review its isolation requirements.",
        )?;
    }
    if host_pid == Some(true) {
        observe(
            scan,
            location,
            "kubernetes.host-pid",
            Severity::High,
            "Pod specification explicitly requests the host PID namespace; review the required host access.",
        )?;
    }

    if host_ipc == Some(true) {
        observe(
            scan,
            location,
            "kubernetes.host-ipc",
            Severity::Medium,
            "Pod specification explicitly requests the host IPC namespace; review its isolation requirements.",
        )?;
    }

    for group in [
        containers.as_slice(),
        optional_array(spec, "initContainers")?,
        optional_array(spec, "ephemeralContainers")?,
    ] {
        budget.charge(group.len())?;
        for container in group {
            let container = object(container)?;
            let context = optional_object(container, "securityContext")?;
            let root = RootControls::parse(context)?.inherit(pod_controls);
            let privileged = context
                .map(|c| optional_bool(c, "privileged"))
                .transpose()?
                .flatten();
            let escalation = context
                .map(|c| optional_bool(c, "allowPrivilegeEscalation"))
                .transpose()?
                .flatten();

            let seccomp = seccomp_type(context)?.or(pod_seccomp);
            let readonly = context
                .map(|c| optional_bool(c, "readOnlyRootFilesystem"))
                .transpose()?
                .flatten();
            if seccomp == Some("Unconfined") {
                observe(
                    scan,
                    location,
                    "kubernetes.seccomp-unconfined",
                    Severity::Medium,
                    "Effective supplied seccomp profile explicitly selects Unconfined; review the process isolation policy.",
                )?;
            }
            if readonly == Some(false) {
                observe(
                    scan,
                    location,
                    "kubernetes.root-filesystem-writable",
                    Severity::Low,
                    "Container security context explicitly disables read-only root filesystem; review the write requirements.",
                )?;
            }

            if privileged == Some(true) {
                observe(
                    scan,
                    location,
                    "kubernetes.privileged",
                    Severity::High,
                    "Container security context explicitly requests privileged mode; review intended isolation.",
                )?;
            }
            if escalation == Some(true) {
                observe(
                    scan,
                    location,
                    "kubernetes.privilege-escalation",
                    Severity::Medium,
                    "Container security context explicitly allows privilege escalation; runtime behavior is not established.",
                )?;
            }
            if root.uid == Some(0) {
                observe(
                    scan,
                    location,
                    "kubernetes.root-user",
                    Severity::Medium,
                    "Effective supplied security context explicitly selects UID 0; host UID and runtime admission are not established.",
                )?;
            }
            if root.require_non_root == Some(false) {
                observe(
                    scan,
                    location,
                    "kubernetes.non-root-disabled",
                    Severity::Low,
                    "Effective supplied security context does not require non-root execution; this does not establish the running UID.",
                )?;
            }
            if root.missing()
                || seccomp.is_some_and(|profile| {
                    !matches!(
                        profile,
                        "Unconfined" | "RuntimeDefault" | "Localhost" | "OCI"
                    )
                })
            {
                // One uncertainty event per container with incomplete
                // explicit root controls or an unsupported seccomp type. Do not
                // infer image UID, defaults, runtime behavior or admission policy.
                scan.unknown += 1;
            }
            if uses_host_path(container, &by_name, budget)? {
                observe(
                    scan,
                    location,
                    "kubernetes.host-path",
                    Severity::High,
                    "Container declares a mount or device referencing a hostPath volume; review intended host data access.",
                )?;
            }
            if lacks_image_digest(container)? {
                observe(
                    scan,
                    location,
                    "kubernetes.image-unpinned",
                    Severity::Low,
                    "Supplied image reference has no digest separator; review reproducibility and image provenance.",
                )?;
            }
        }
    }
    Ok(())
}

fn inspect_manifest(
    manifest: &Object,
    location: usize,
    scan: &mut Scan,
    budget: &mut Budget,
) -> Result<(), &'static str> {
    budget.charge(1)?;
    let api_version = required_text(manifest, "apiVersion", 256)?;
    let kind = required_text(manifest, "kind", 128)?;
    let Some(spec) = pod_spec(manifest, api_version, kind)? else {
        scan.unknown += 1;
        return Ok(());
    };
    inspect_pod(spec, location, scan, budget)?;
    scan.inspected += 1;
    Ok(())
}

/// Inspect supported workloads in one supplied JSON object or a flat v1 List.
/// `inspected` counts supported manifest objects. `unknown` counts uncertainty
/// events: one for each unsupported manifest item, and one per inspected
/// container lacking either explicit effective root control or with an
/// unsupported explicit seccomp type. It is not a count of distinct objects.
/// The location is the one-based manifest item
/// index including unsupported items (1 for a single object).
///
/// The byte/node bound is enforced by the calling JSON reader. This traversal
/// separately bounds objects and selected nested records, refuses malformed
/// consumed shapes, and returns no partially valid summary on error.
pub fn parse(value: &Value) -> Result<Scan, &'static str> {
    let manifest = object(value)?;
    let api_version = required_text(manifest, "apiVersion", 256)?;
    let kind = required_text(manifest, "kind", 128)?;
    let mut scan = Scan {
        inspected: 0,
        unknown: 0,
        observations: Vec::new(),
    };
    let mut budget = Budget::default();
    if api_version == "v1" && kind == "List" {
        let items = manifest
            .get("items")
            .and_then(Value::as_array)
            .ok_or("Kubernetes List requires an items array")?;
        if items.len() > MAX_RECORDS {
            return Err("Kubernetes manifest record limit exceeded");
        }
        for (index, item) in items.iter().enumerate() {
            inspect_manifest(object(item)?, index + 1, &mut scan, &mut budget)?;
        }
    } else {
        inspect_manifest(manifest, 1, &mut scan, &mut budget)?;
    }
    Ok(scan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pod(spec: Value) -> Value {
        json!({"apiVersion":"v1","kind":"Pod","spec":spec})
    }

    fn labels(scan: &Scan) -> Vec<(&str, usize)> {
        scan.observations
            .iter()
            .map(|observation| (observation.id, observation.location))
            .collect()
    }

    #[test]
    fn respects_effective_pod_controls_and_container_overrides() {
        let value = pod(json!({
            "securityContext":{"runAsUser":1000,"runAsNonRoot":true},
            "hostNetwork":true, "hostPID":true,
            "containers":[{
                "name":"PRIVATE-CONTAINER",
                "securityContext":{"runAsUser":0,"runAsNonRoot":false,"privileged":true,"allowPrivilegeEscalation":true},
                "image":"fixture.local.PRIVATE-IMAGE:tag"
            }],
            "initContainers":[{"image":"fixture@sha256:example","securityContext":{"privileged":false}}],
            "ephemeralContainers":[{"securityContext":{"runAsUser":null,"runAsNonRoot":null}}]
        }));
        let scan = parse(&value).unwrap();
        assert_eq!((scan.inspected, scan.unknown), (1, 0));
        assert_eq!(
            labels(&scan),
            [
                ("kubernetes.host-network", 1),
                ("kubernetes.host-pid", 1),
                ("kubernetes.privileged", 1),
                ("kubernetes.privilege-escalation", 1),
                ("kubernetes.root-user", 1),
                ("kubernetes.non-root-disabled", 1),
                ("kubernetes.image-unpinned", 1)
            ]
        );
        for observation in &scan.observations {
            assert!(!observation.detail.contains("PRIVATE"));
        }

        let value = pod(json!({
            "securityContext":{"runAsUser":0,"runAsNonRoot":false},
            "containers":[{"securityContext":{"runAsUser":1000,"runAsNonRoot":true}}],
            "initContainers":[{"securityContext":{"runAsUser":1}}]
        }));
        let scan = parse(&value).unwrap();
        // The regular container overrides both pod settings. The init
        // container only overrides UID, and inherits explicit false.
        assert_eq!(labels(&scan), [("kubernetes.non-root-disabled", 1)]);
        assert_eq!(scan.unknown, 0);
    }

    #[test]
    fn explicit_isolation_controls_follow_container_precedence() {
        let value = pod(json!({
            "hostIPC":true,
            "securityContext":{"runAsUser":1000,"runAsNonRoot":true,"seccompProfile":{"type":"Unconfined"}},
            "containers":[
                {"securityContext":{"seccompProfile":{"type":"RuntimeDefault"},"readOnlyRootFilesystem":true}},
                {"securityContext":{"readOnlyRootFilesystem":false}}
            ],
            "initContainers":[{"securityContext":{"seccompProfile":{"type":"Localhost","localhostProfile":"PRIVATE"}}}],
            "ephemeralContainers":[{"securityContext":{"seccompProfile":null}}]
        }));
        let scan = parse(&value).unwrap();
        assert_eq!((scan.inspected, scan.unknown), (1, 0));
        assert_eq!(
            labels(&scan),
            [
                ("kubernetes.host-ipc", 1),
                ("kubernetes.seccomp-unconfined", 1),
                ("kubernetes.root-filesystem-writable", 1),
                ("kubernetes.seccomp-unconfined", 1)
            ]
        );
    }

    #[test]
    fn unknown_explicit_profile_does_not_inherit_the_pod_profile() {
        let value = pod(json!({
            "hostIPC":false,
            "securityContext":{"runAsUser":1000,"runAsNonRoot":true,"seccompProfile":{"type":"Unconfined"}},
            "containers":[{"securityContext":{"seccompProfile":{"type":"FutureProfile"}}}]
        }));
        let scan = parse(&value).unwrap();
        assert_eq!(scan.unknown, 1);
        assert!(scan.observations.is_empty());
    }

    #[test]
    fn absent_fields_are_unknown_not_positive_runtime_claims() {
        let value = pod(json!({
            "containers":[{}, {"securityContext":{"runAsUser":1000}}, {"securityContext":{"runAsNonRoot":true}}],
            "ephemeralContainers":[{"securityContext":null}]
        }));
        let scan = parse(&value).unwrap();
        assert_eq!((scan.inspected, scan.unknown), (1, 4));
        assert!(scan.observations.is_empty());
    }

    #[test]
    fn host_path_is_only_observed_for_a_container_reference_not_unused_volumes() {
        let value = pod(json!({
            "securityContext":{"runAsUser":1000,"runAsNonRoot":true},
            "volumes":[
                {"name":"mounted","hostPath":{"path":"/PRIVATE-HOST"}},
                {"name":"unused","hostPath":{"path":"/PRIVATE-UNUSED"}},
                {"name":"scratch","emptyDir":{}}
            ],
            "containers":[
                {"volumeMounts":[{"name":"mounted","mountPath":"/PRIVATE-MOUNT"},{"name":"scratch","mountPath":"/scratch"}],
                 "volumeDevices":[{"name":"mounted","devicePath":"/PRIVATE-DEVICE"}]},
                {"volumeMounts":[{"name":"scratch","mountPath":"/tmp"}]}
            ]
        }));
        let scan = parse(&value).unwrap();
        assert_eq!(labels(&scan), [("kubernetes.host-path", 1)]);
        assert_eq!(scan.unknown, 0);

        // A StatefulSet may generate its Pod volumes from a claim template.
        // There is no explicitly declared hostPath to report in this example.
        let value = json!({
            "apiVersion":"apps/v1","kind":"StatefulSet",
            "spec":{"volumeClaimTemplates":[{"metadata":{"name":"data"}}],
                    "template":{"spec":{
                "securityContext":{"runAsUser":1000,"runAsNonRoot":true},
                "containers":[{"volumeMounts":[{"name":"data","mountPath":"/var/data"}]}]
            }}}
        });
        let scan = parse(&value).unwrap();
        assert_eq!((scan.inspected, scan.unknown), (1, 0));
        assert!(scan.observations.is_empty());
    }

    #[test]
    fn list_locations_and_supported_template_paths_are_exact() {
        let spec = json!({"containers":[{"securityContext":{"runAsUser":0,"runAsNonRoot":true}}]});
        let value = json!({"apiVersion":"v1","kind":"List","items":[
            {"apiVersion":"vendor.test/v1","kind":"Deployment","spec":{"template":{"spec":spec.clone()}}},
            {"apiVersion":"apps/v1","kind":"Deployment","spec":{"template":{"spec":spec.clone()}}},
            {"apiVersion":"batch/v1","kind":"Job","spec":{"template":{"spec":spec.clone()}}},
            {"apiVersion":"batch/v1","kind":"CronJob","spec":{"jobTemplate":{"spec":{"template":{"spec":spec.clone()}}}}},
            {"apiVersion":"apps/v1","kind":"StatefulSet","spec":{"template":{"spec":spec.clone()}}},
            {"apiVersion":"apps/v1","kind":"DaemonSet","spec":{"template":{"spec":spec.clone()}}},
            {"apiVersion":"apps/v1","kind":"ReplicaSet","spec":{"template":{"spec":spec.clone()}}},
            {"apiVersion":"v1","kind":"ReplicationController","spec":{"template":{"spec":spec.clone()}}},
            {"apiVersion":"apps/v1beta2","kind":"Deployment","spec":{"template":{"spec":spec.clone()}}},
            {"apiVersion":"v1","kind":"List","items":[pod(spec)]}
        ]});
        let scan = parse(&value).unwrap();
        assert_eq!((scan.inspected, scan.unknown), (7, 3));
        assert_eq!(
            labels(&scan),
            (2..=8)
                .map(|i| ("kubernetes.root-user", i))
                .collect::<Vec<_>>()
        );
        let empty = parse(&json!({"apiVersion":"v1","kind":"List","items":[]})).unwrap();
        assert_eq!((empty.inspected, empty.unknown), (0, 0));
    }

    #[test]
    fn malformed_selected_fields_fail_without_raw_content_in_errors() {
        for invalid in [
            json!([]),
            json!({"apiVersion":"v1","kind":"List","items":"PRIVATE"}),
            json!({"apiVersion":"apps/v1","kind":"Deployment","spec":{"template":"PRIVATE"}}),
            pod(json!({"containers":[]})),
            pod(json!({"containers":[{"securityContext":"PRIVATE"}]})),
            pod(
                json!({"securityContext":{"runAsUser":"PRIVATE"},"containers":[{"securityContext":{"runAsUser":1000}}]}),
            ),
            pod(json!({"containers":[{"securityContext":{"runAsUser":0.0}}]})),
            pod(json!({"containers":[{"securityContext":{"runAsUser":-1}}]})),
            pod(json!({"hostNetwork":"PRIVATE","containers":[{}]})),
            pod(json!({"hostIPC":"PRIVATE","containers":[{}]})),
            pod(json!({"containers":[{"securityContext":{"readOnlyRootFilesystem":"PRIVATE"}}]})),
            pod(json!({"containers":[{"securityContext":{"seccompProfile":{"type":false}}}]})),
            pod(json!({"securityContext":{"seccompProfile":"PRIVATE"},"containers":[{}]})),
            pod(json!({"containers":[{"securityContext":{"runAsNonRoot":"PRIVATE"}}]})),
            pod(json!({"containers":[{"securityContext":{"allowPrivilegeEscalation":"PRIVATE"}}]})),
            pod(json!({"containers":[{"image":["PRIVATE"]}]})),
            pod(json!({"volumes":[{"name":"x","hostPath":{}}],"containers":[{}]})),
            pod(json!({"volumes":[{"name":"x"},{"name":"x"}],"containers":[{}]})),
            pod(
                json!({"volumes":[{"name":"x","emptyDir":{}}],"containers":[{"volumeMounts":[{"name":"x"}]}]}),
            ),
        ] {
            let error = parse(&invalid).expect_err("malformed fixture was accepted");
            assert!(!error.contains("PRIVATE"));
        }
    }

    #[test]
    fn image_digest_observation_is_conservative_and_never_resolves_references() {
        let value = pod(json!({
            "securityContext":{"runAsUser":1000,"runAsNonRoot":true},
            "containers":[
                {"image":"repo/image:tag"},
                {"image":"registry.test:5000/image"},
                {"image":"repo/image@sha256:fixture-digest"},
                {"image":"repo/image:tag@sha256:fixture-digest"},
                {"image":"repo/image@sha512:other"},
                {"image":"{{ .Values.image }}"},
                {"image":"https://not-an-image.test/path"},
                {"image":"repo//image"},
                {"image":""},
                {}
            ]
        }));
        let scan = parse(&value).unwrap();
        assert_eq!(
            labels(&scan),
            [
                ("kubernetes.image-unpinned", 1),
                ("kubernetes.image-unpinned", 1)
            ]
        );
        assert_eq!(scan.unknown, 0);
    }

    #[test]
    fn record_and_observation_limits_are_inclusive_and_never_partial() {
        let unsupported = json!({"apiVersion":"v1","kind":"ConfigMap"});
        let value =
            json!({"apiVersion":"v1","kind":"List","items":vec![unsupported.clone();MAX_RECORDS]});
        let scan = parse(&value).unwrap();
        assert_eq!((scan.inspected, scan.unknown), (0, MAX_RECORDS));
        let mut oversized = value;
        oversized["items"].as_array_mut().unwrap().push(unsupported);
        assert!(parse(&oversized).is_err());

        let container = json!({"securityContext":{"runAsUser":1000,"runAsNonRoot":true}});
        let oversized = pod(json!({"containers":vec![container;MAX_RECORDS]}));
        assert!(parse(&oversized).is_err()); // one workload plus 50,000 rows

        // A lower number of containers can still exceed the independent
        // output budget through multiple explicit observations each.
        let noisy = json!({"securityContext":{"runAsUser":0,"runAsNonRoot":false,"privileged":true,"allowPrivilegeEscalation":true}});
        let oversized = pod(json!({"containers":vec![noisy;MAX_OBSERVATIONS/4+1]}));
        assert!(parse(&oversized).is_err());
    }
}
