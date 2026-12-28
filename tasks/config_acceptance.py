"""Packaged local config review against this repository's actual dependency graph.

The test harness exports Cargo metadata, never the AuditGlass executable.
The raw export contains filesystem paths and remains in a temporary directory.
"""
import json
import pathlib
import subprocess
import sys
import tempfile

exe = pathlib.Path(sys.argv[1]).resolve(strict=True)
platform = "x86_64-pc-windows-msvc" if sys.platform == "win32" else "x86_64-unknown-linux-gnu"
with tempfile.TemporaryDirectory(prefix="AuditGlass config ") as temp:
    src = pathlib.Path(temp) / "cargo-metadata.json"
    metadata = subprocess.run(
        ["cargo", "+stable", "metadata", "--locked", "--offline", "--format-version", "1",
         "--filter-platform", platform],
        capture_output=True, check=True, timeout=30,
    )
    src.write_bytes(metadata.stdout)
    expected = json.loads(metadata.stdout)["packages"]
    output = subprocess.run(
        [str(exe), "config-review", "--format", "cargo-metadata", "--input", str(src)],
        capture_output=True, check=True, timeout=10,
    )
    report = json.loads(output.stdout)
    scan = report["scan"]
    if scan["inspected"] != len(expected) or not expected:
        raise SystemExit("Packaged configuration evidence count mismatch")
    build_scripts = {
        index for index, package in enumerate(expected, 1)
        if any("custom-build" in target["kind"] for target in package["targets"])
    }
    observed = {
        item["location"] for item in scan["observations"] if item["id"] == "cargo.build-script"
    }
    if observed != build_scripts:
        raise SystemExit("Packaged build-script observation mismatch")
    # Only the prescribed normalized fields may survive production parsing.
    if any(set(item) != {"id", "severity", "detail", "location"} for item in scan["observations"]):
        raise SystemExit("Unexpected normalized observation fields")
    if str(src).encode() in output.stdout:
        raise SystemExit("Unexpected source path in report")
    print(f"Real Cargo metadata acceptance: {len(expected)} package records, "
          f"{len(build_scripts)} declared build-script records")

# Exercise the packaged CLI against independent synthetic workload contracts.
subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name("kubernetes_policy_acceptance.py")), str(exe)],
               check=True, timeout=120)
