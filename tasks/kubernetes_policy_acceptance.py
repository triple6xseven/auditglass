"""Independent local configuration review contract; no Kubernetes API calls."""
import collections
import json
import pathlib
import subprocess
import sys
import tempfile

EXE = pathlib.Path(sys.argv[1]).resolve(strict=True)
ROOT = {"runAsUser": 1000, "runAsNonRoot": True}
IPC = "kubernetes.host-ipc"
SECCOMP = "kubernetes.seccomp-unconfined"
WRITABLE = "kubernetes.root-filesystem-writable"


def pod(profile=None, containers=None, **extra):
    context = dict(ROOT)
    if profile is not None:
        context["seccompProfile"] = {"type": profile}
    return {"apiVersion": "v1", "kind": "Pod", "spec": {
        "securityContext": context, "containers": containers or [{}], **extra}}


# Explicit, synthetic declarations only. Missing fields are not proof that
# protections are present; default and admission behavior are out of scope.
cases = [
    ("explicit-controls", pod("Unconfined", [{"securityContext": {"readOnlyRootFilesystem": False}}], hostIPC=True), [IPC, SECCOMP, WRITABLE], 0),
    ("explicit-hardened", pod("RuntimeDefault", [{"securityContext": {"readOnlyRootFilesystem": True}}], hostIPC=False), [], 0),
    ("container-override", pod("Unconfined", [{"securityContext": {"seccompProfile": {"type": "RuntimeDefault"}}}]), [], 0),
    ("container-declaration", pod("RuntimeDefault", [{"securityContext": {"seccompProfile": {"type": "Unconfined"}}}]), [SECCOMP], 0),
    ("inherited-init-and-ephemeral", pod("Unconfined", initContainers=[{}], ephemeralContainers=[{}]), [SECCOMP] * 3, 0),
    ("unrecognized-not-inherited", pod("Unconfined", [{"securityContext": {"seccompProfile": {"type": "FutureProfile"}}}]), [], 1),
    ("absent-is-not-observation", pod(), [], 0),
    ("per-workload-ipc", pod(containers=[{}, {}], hostIPC=True), [IPC], 0),
]
failures = []
with tempfile.TemporaryDirectory(prefix="AuditGlass Kubernetes policy ") as directory:
    source = pathlib.Path(directory) / "fixture.json"
    for name, manifest, expected, unknown in cases:
        source.write_text(json.dumps(manifest), encoding="utf-8")
        result = subprocess.run([str(EXE), "config-review", "--format", "kubernetes", "--input", str(source)],
                                capture_output=True, timeout=10, check=True)
        scan = json.loads(result.stdout)["scan"]
        actual = collections.Counter(item["id"] for item in scan["observations"])
        wanted = collections.Counter(expected)
        if actual != wanted or scan["unknown"] != unknown or scan["inspected"] != 1:
            failures.append(name)
            print(f"FAIL {name}: expected {dict(wanted)}, observed {dict(actual)}; unknown {scan['unknown']} vs {unknown}")
        else:
            print(f"PASS {name}")
    # Reject consumed fields with invalid types, without copying private input.
    for name, manifest in [
        ("invalid-ipc", pod(hostIPC="PRIVATE-MARKER")),
        ("invalid-readonly", pod(containers=[{"securityContext": {"readOnlyRootFilesystem": "PRIVATE-MARKER"}}])),
        ("invalid-profile", pod(containers=[{"securityContext": {"seccompProfile": {"type": ["PRIVATE-MARKER"]}}}])),
    ]:
        source.write_text(json.dumps(manifest), encoding="utf-8")
        result = subprocess.run([str(EXE), "config-review", "--format", "kubernetes", "--input", str(source)],
                                capture_output=True, timeout=10)
        if result.returncode == 0 or b"PRIVATE-MARKER" in result.stdout + result.stderr:
            failures.append(name)
            print(f"FAIL {name}")
        else:
            print(f"PASS {name}")
print(f"Kubernetes policy contracts: {11 - len(failures)}/11")
raise SystemExit(bool(failures))
