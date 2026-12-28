"""Exercise the packaged offline npm/OSV analyzer on known synthetic data.

Usage: python tasks/sca_acceptance.py PATH_TO_AUDITGLASS
No package manager, registry requests, installation or external data. All
package names, advisory IDs, and versions below are deliberately synthetic.
The OSV range fixtures follow the event definitions at
https://ossf.github.io/osv-schema/#affectedrangesevents-fields.
"""

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import zipfile


CASE = "synthetic-sca"
MARKER = "PRIVATE_SYNTHETIC_SCA_MARKER"
CORE = "auditglass-fixture-core"
PARENT = "auditglass-fixture-parent"
OTHER_PARENT = "auditglass-fixture-other"
ALIAS = "auditglass-fixture-alias"
LAST = "auditglass-fixture-last"
LIMIT = "auditglass-fixture-limit"
PRE = "auditglass-fixture-pre"
SCOPED = "@auditglass-fixture/scoped"
UNSUPPORTED = "auditglass-fixture-unsupported"
LOCAL = "auditglass-fixture-local"
AD_CORE = "GHSA-2222-3333-4444"
AD_LAST = "GHSA-2222-3333-5555"
AD_LIMIT = "GHSA-2222-3333-6666"
AD_PRE = "GHSA-2222-3333-7777"
AD_SCOPED = "GHSA-2222-3333-8888"
AD_UNSUPPORTED = "GHSA-2222-3333-9999"
AD_WITHDRAWN = "GHSA-2222-3333-cccc"
AD_OTHER = "GHSA-2222-3333-ffff"
AD_DUPLICATE = "GHSA-2222-3333-gggg"
SYNTHETIC_ALIAS = "CVE-2099-0001"
REPORT_KEYS = {
    "schema", "case_id", "lock_records", "unknown_lock_records", "unique_packages",
    "database", "invalid_advisories", "duplicate_advisories", "withdrawn_advisories",
    "relevant_advisories", "unsupported_checks", "matched_packages", "findings",
    "coverage_note",
}
FINDING_KEYS = {
    "package", "version", "occurrences", "dev_only", "advisory_id", "aliases", "severity", "fixed_in",
}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def encoded(value):
    # Stable input bytes, including deterministic property order.
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def entry(package, version, *, dev=False, dev_optional=False, alias=False):
    basename = package.rsplit("/", 1)[-1]
    result = {
        "version": version,
        "resolved": f"https://registry.npmjs.org/{package}/-/{basename}-{version}.tgz",
        "description": MARKER,
    }
    if alias:
        result["name"] = package
    if dev:
        result["dev"] = True
    if dev_optional:
        result["devOptional"] = True
    return result


def lockfile(patched=False):
    core = "1.2.4" if patched else "1.2.3"
    last = "2.0.1" if patched else "2.0.0"
    limit = "3.0.2" if patched else "3.0.1"
    pre = "1.0.0" if patched else "1.0.0-beta.2"
    scoped = "4.1.1" if patched else "4.1.0+build.5"
    return {
        "name": "auditglass-fixture-project",
        "version": "0.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {
            "": {"name": "auditglass-fixture-project", "version": "0.0.0", "description": MARKER},
            f"node_modules/{PARENT}": entry(PARENT, "1.0.0"),
            f"node_modules/{OTHER_PARENT}": entry(OTHER_PARENT, "1.0.0"),
            f"node_modules/{CORE}": entry(CORE, core, dev=True),
            f"node_modules/{PARENT}/node_modules/{CORE}": entry(CORE, core),
            # An installed alias has its actual package identity in name.
            f"node_modules/{ALIAS}": entry(CORE, core, dev=True, alias=True),
            # Same package, different below-introduced version: must not match.
            f"node_modules/{OTHER_PARENT}/node_modules/{CORE}": entry(CORE, "1.2.2"),
            f"node_modules/{LAST}": entry(LAST, last),
            f"node_modules/{LIMIT}": entry(LIMIT, limit, dev=True),
            f"node_modules/{PRE}": entry(PRE, pre, dev=True, dev_optional=True),
            f"node_modules/{PARENT}/node_modules/{SCOPED}": entry(SCOPED, scoped, dev=True),
            # Exact-version enumeration includes build metadata identity, not
            # merely equal SemVer precedence. This distinct build is not listed.
            f"node_modules/{SCOPED}": entry(SCOPED, "4.1.0+build.6"),
            f"node_modules/{UNSUPPORTED}": entry(UNSUPPORTED, "1.0.0"),
            f"node_modules/{LOCAL}": {"version": "1.0.0", "resolved": "file:../" + MARKER},
        },
    }


def advisory(advisory_id, package, *, events=None, versions=None, aliases=None,
             withdrawn=False, ecosystem="npm", ranges=None, severity=None):
    affected = {"package": {"ecosystem": ecosystem, "name": package}}
    if versions is not None:
        affected["versions"] = versions
    if events is not None:
        affected["ranges"] = [{"type": "SEMVER", "events": events}]
    if ranges is not None:
        affected["ranges"] = ranges
    result = {
        "schema_version": "1.7.0",
        "id": advisory_id,
        "modified": "2026-01-01T00:00:00Z",
        "summary": MARKER,
        "details": MARKER,
        "references": [{"type": "ADVISORY", "url": "https://example.invalid/" + MARKER}],
        "affected": [affected],
    }
    if aliases is not None:
        result["aliases"] = aliases
    if withdrawn:
        result["withdrawn"] = "2026-01-02T00:00:00Z"
    if severity is not None:
        result["database_specific"] = {"severity": severity}
    return result


def database_records():
    core = advisory(AD_CORE, CORE, events=[{"introduced": "1.2.3"}, {"fixed": "1.2.4"}],
                    aliases=[SYNTHETIC_ALIAS], severity="HIGH")
    # This advisory would match a different locked package, but duplicated
    # advisory IDs are ambiguous and their matches must be removed entirely.
    ambiguous = advisory(AD_DUPLICATE, PARENT, versions=["1.0.0"])
    return [
        core,
        advisory(AD_LAST, LAST, events=[{"introduced": "0"}, {"last_affected": "2.0.0"}]),
        advisory(AD_LIMIT, LIMIT, events=[{"introduced": "3.0.0"}, {"limit": "3.0.2"}]),
        advisory(AD_PRE, PRE, events=[{"introduced": "1.0.0-beta.1"}, {"fixed": "1.0.0"}]),
        advisory(AD_SCOPED, SCOPED, versions=["4.1.0+build.5"]),
        # Git ranges cannot be resolved from npm lock versions. A nonmatching
        # explicit version is present; unsupported coverage must remain visible.
        advisory(AD_UNSUPPORTED, UNSUPPORTED, versions=["0.1.0"], ranges=[{
            "type": "GIT", "repo": "https://example.invalid/" + MARKER + ".git",
            "events": [{"introduced": "0"}, {"fixed": "1" * 40}],
        }]),
        advisory(AD_WITHDRAWN, CORE, events=[{"introduced": "0"}], withdrawn=True),
        advisory(AD_OTHER, CORE, versions=["1.2.3"], ecosystem="PyPI"),
        {"summary": MARKER, "affected": []},  # valid JSON, invalid advisory shape
        ambiguous,
        ambiguous,  # duplicate advisory ID, identical supplied record
    ]


def expected_finding(package, version, advisory_id, occurrences, dev_only, fixed_in, aliases=None, severity=None):
    return {
        "package": package,
        "version": version,
        "occurrences": occurrences,
        "dev_only": dev_only,
        "advisory_id": advisory_id,
        "aliases": [] if aliases is None else aliases,
        "severity": severity,
        "fixed_in": fixed_in,
    }


def expected_findings():
    return sorted([
        expected_finding(CORE, "1.2.3", AD_CORE, 3, False, ["1.2.4"], [SYNTHETIC_ALIAS], "high"),
        expected_finding(LAST, "2.0.0", AD_LAST, 1, False, []),
        expected_finding(LIMIT, "3.0.1", AD_LIMIT, 1, True, []),
        expected_finding(PRE, "1.0.0-beta.2", AD_PRE, 1, False, ["1.0.0"]),
        expected_finding(SCOPED, "4.1.0+build.5", AD_SCOPED, 1, True, []),
    ], key=lambda row: (row["package"], row["version"], row["advisory_id"]))


def invoke(exe, lock, osv, output=None):
    command = [str(exe), "sca", "--case", CASE, "--lock", str(lock), "--osv", str(osv)]
    if output is not None:
        command.extend(["--output", str(output)])
    run = subprocess.run(command, capture_output=True, timeout=30)
    require(MARKER.encode() not in run.stdout + run.stderr, "SCA echoed raw synthetic evidence")
    require(run.returncode == 0, f"Packaged SCA invocation failed (exit {run.returncode})")
    raw = output.read_bytes() if output is not None else run.stdout
    require(MARKER.encode() not in raw and b"registry.npmjs.org" not in raw and b"node_modules/" not in raw,
            "SCA leaked raw advisory text, URL or installation path")
    report = json.loads(raw)
    require(set(report) == REPORT_KEYS, "Unexpected SCA report fields")
    require(report["schema"] == 1 and report["case_id"] == CASE, "Unexpected SCA schema/case")
    require(set(report["database"]) == {"files", "records", "bytes"}, "Unexpected database statistics")
    require(all(set(row) == FINDING_KEYS for row in report["findings"]), "Unexpected normalized finding fields")
    require(report["lock_records"] == 13 and report["unknown_lock_records"] == 1
            and report["unique_packages"] == 10, "Locked npm identity/coverage count mismatch")
    require("no matches do not establish safety" in report["coverage_note"], "Missing coverage limitation")
    return report, raw


def verify_full(report, expected, files, records, bytes_read):
    require(report["database"] == {"files": files, "records": records, "bytes": bytes_read},
            "Local OSV database statistics mismatch")
    require(report["invalid_advisories"] == 1 and report["duplicate_advisories"] == 1
            and report["withdrawn_advisories"] == 1 and report["relevant_advisories"] == 6
            and report["unsupported_checks"] == 1,
            "OSV duplicate, withdrawn, invalid, relevant or unsupported accounting mismatch")
    require(report["findings"] == expected, "OSV affected interval or exact locked identity mismatch")
    require(report["matched_packages"] == len(expected), "Unique matching package-version count mismatch")


def verify_transition_matrix(exe, root):
    """Use an independently labeled state-pair matrix, not the engine as oracle."""
    from itertools import product

    package_a, package_b = "auditglass-matrix-a", "auditglass-matrix-b"
    adv_a, adv_b = "ADVISORY-MATRIX-A", "ADVISORY-MATRIX-B"
    a_old = (package_a, "1.0.0", adv_a)
    a_new = (package_a, "1.1.0", adv_a)
    b_old = (package_b, "1.0.0", adv_b)
    for ecosystem, osv_ecosystem in (("npm", "npm"), ("cargo", "crates.io")):
        # Each explicit state contains independently specified expected
        # exact row keys and unknown-record counts. No inferred remediation.
        states = {
            "fixed": ([(package_a, "2.0.0", True)], {}, 0),
            "old": ([(package_a, "1.0.0", True)], {a_old: 1}, 0),
            "old-reencoded": ([(package_a, "1.0.0", True)], {a_old: 1}, 0),
            "other-affected-version": ([(package_a, "1.1.0", True)], {a_new: 1}, 0),
            "replacement": ([(package_b, "1.0.0", True)], {b_old: 1}, 0),
            "both": ([(package_a, "1.0.0", True), (package_b, "1.0.0", True)],
                     {a_old: 1, b_old: 1}, 0),
            "unknown-origin": ([(package_a, "1.0.0", False)], {}, 1),
            "partial": ([(package_a, "1.0.0", True), (package_b, "1.0.0", False)],
                        {a_old: 1}, 1),
            "same-package-two-versions": ([(package_a, "1.0.0", True), (package_a, "1.1.0", True)],
                                          {a_old: 1, a_new: 1}, 0),
        }
        if ecosystem == "npm":
            states["duplicate-installation"] = ([(package_a, "1.0.0", True)] * 2, {a_old: 2}, 0)
        else:
            # Cargo duplicate identities are ambiguous rather than two
            # installations; they must become unknown, not a clean result.
            states["duplicate-identity"] = ([(package_a, "1.0.0", True)] * 2, {}, 2)
        records = [advisory(adv_a, package_a, ecosystem=osv_ecosystem,
                            events=[{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]),
                   advisory(adv_b, package_b, ecosystem=osv_ecosystem,
                            versions=["1.0.0"])]
        feed = root / f"matrix-{ecosystem}.json"
        payload = encoded(records)
        feed.write_bytes(payload)
        digest = hashlib.sha256(b"auditglass-osv-admitted-json-v1\0"
                                + len(payload).to_bytes(8, "big") + payload).hexdigest()
        paths = {}
        for label, (rows, _, _) in states.items():
            lock = root / f"matrix-{ecosystem}-{label}.lock"
            paths[label] = lock
            if ecosystem == "npm":
                packages = {"": {"version": "0.0.0"}}
                for i, (name, version, known) in enumerate(rows):
                    item = entry(name, version) if known else {
                        "version": version, "resolved": "file:../" + MARKER}
                    packages[f"node_modules/parent-{i}/node_modules/{name}"] = item
                lock.write_bytes(encoded({"lockfileVersion": 3, "packages": packages}))
            else:
                lines = ["version = 4"]
                for name, version, known in rows:
                    lines.extend(["[[package]]", f'name = "{name}"', f'version = "{version}"'])
                    if known:
                        lines.append('source = "registry+https://github.com/rust-lang/crates.io-index"')
                lock.write_bytes(("\n".join(lines) + "\n").encode())
            if label == "old-reencoded":
                lock.write_bytes(lock.read_bytes() + b"\n")

        def check_side(report, state):
            rows, expected, unknown = state
            actual = {(r["package"], r["version"], r["advisory_id"]): r["occurrences"]
                      for r in report["findings"]}
            require(len(actual) == len(report["findings"]) and actual == expected,
                    f"{ecosystem}: matrix finding identity mismatch")
            require(report["lock_records"] == len(rows)
                    and report["unknown_lock_records"] == unknown,
                    f"{ecosystem}: matrix coverage mismatch")
        for left, right in product(states, repeat=2):
            before, after = paths[left], paths[right]
            run = subprocess.run([str(exe), "sca-retest", "--case", CASE,
                                  "--ecosystem", ecosystem, "--before", str(before),
                                  "--after", str(after), "--osv", str(feed)],
                                 capture_output=True, timeout=30)
            label = f"{ecosystem} {left} -> {right}"
            require(run.returncode == 0 and MARKER.encode() not in run.stdout + run.stderr,
                    f"{label}: paired matrix invocation failed")
            pair = json.loads(run.stdout)
            check_side(pair["before"], states[left])
            check_side(pair["after"], states[right])
            if {left, right} == {"old", "old-reencoded"}:
                require(pair["before"] == pair["after"] and pair["lock_bytes_changed"],
                        f"{label}: formatting-only change altered normalized evidence")
            old, new = states[left][1], states[right][1]
            retained = old.keys() & new.keys()
            before_bytes, after_bytes = before.read_bytes(), after.read_bytes()
            require(pair["retained_matches"] == len(retained)
                    and pair["added_matches"] == len(new.keys() - old.keys())
                    and pair["not_observed_after"] == len(old.keys() - new.keys())
                    and pair["retained_metadata_changed"] == sum(old[k] != new[k] for k in retained)
                    and pair["selected_ecosystem_advisories"] == 2
                    and pair["selected_ecosystem_data_present"]
                    and pair["lock_bytes_changed"] == (before_bytes != after_bytes)
                    and pair["before_lock_sha256"] == hashlib.sha256(before_bytes).hexdigest()
                    and pair["after_lock_sha256"] == hashlib.sha256(after_bytes).hexdigest()
                    and pair["advisory_stream_sha256"] == digest,
                    f"{label}: paired delta or receipt mismatch")
        print(f"Paired SCA matrix: {ecosystem} {len(states) ** 2} directed state pairs, all expected rows, coverage and receipts matched.")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python tasks/sca_acceptance.py PATH_TO_AUDITGLASS")
    exe = pathlib.Path(sys.argv[1]).resolve(strict=True)
    records = database_records()
    expected = expected_findings()
    with tempfile.TemporaryDirectory(prefix="AuditGlass SCA ") as temp:
        root = pathlib.Path(temp)
        before, after = root / "before-lock.json", root / "after-lock.json"
        before.write_bytes(encoded(lockfile()))
        after.write_bytes(encoded(lockfile(patched=True)))
        array_file = root / "advisories.json"
        array_file.write_bytes(encoded(records))
        single_file = root / "one-advisory.json"
        single_file.write_bytes(encoded(records[0]))
        directory = root / "local-advisories"
        directory.mkdir()
        entries = [(f"{index:03d}.json", encoded(record)) for index, record in enumerate(records)]
        for name, payload in reversed(entries):
            (directory / name).write_bytes(payload)
        (directory / "README.txt").write_text(MARKER, encoding="utf-8")
        byte_sum = sum(len(data) for _, data in entries)
        archive = root / "local-advisories.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zipped:
            # Deliberately reverse member order; normalized output must not
            # depend on archive insertion order. No extraction is needed.
            for name, payload in reversed(entries):
                info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                zipped.writestr(info, payload)
            zipped.writestr("README.txt", MARKER)
        with zipfile.ZipFile(archive) as zipped:
            require(all(info.compress_type == zipfile.ZIP_DEFLATED for info in zipped.infolist()
                        if info.filename.endswith(".json")), "ZIP fixture must use actual deflate entries")

        array_report, array_raw = invoke(exe, before, array_file)
        verify_full(array_report, expected, 1, len(records), array_file.stat().st_size)
        repeated, repeated_raw = invoke(exe, before, array_file)
        require(repeated == array_report and repeated_raw == array_raw, "Repeated local SCA is nondeterministic")

        directory_report, directory_raw = invoke(exe, before, directory)
        verify_full(directory_report, expected, len(records), len(records), byte_sum)
        zip_report, zip_raw = invoke(exe, before, archive)
        verify_full(zip_report, expected, len(records), len(records), byte_sum)
        require(directory_report == zip_report and directory_raw == zip_raw,
                "Directory and deflated ZIP of identical advisory records differ")

        single_report, _ = invoke(exe, before, single_file)
        require(single_report["findings"] == [next(row for row in expected if row["package"] == CORE)]
                and single_report["matched_packages"] == 1 and single_report["relevant_advisories"] == 1
                and single_report["database"] == {"files": 1, "records": 1, "bytes": single_file.stat().st_size}
                and all(single_report[key] == 0 for key in ["invalid_advisories", "duplicate_advisories",
                    "withdrawn_advisories", "unsupported_checks"]), "Single-advisory OSV mismatch")

        # Change only matched locked dependency versions. The true fixed
        # endpoints are used exactly; last_affected/limit and exact-list
        # cases move outside the supplied ranges without claiming remediation.
        output = root / "after-report.json"
        patched_report, _ = invoke(exe, after, archive, output=output)
        verify_full(patched_report, [], len(records), len(records), byte_sum)
        require(patched_report["unknown_lock_records"] == array_report["unknown_lock_records"]
                and patched_report["unsupported_checks"] == array_report["unsupported_checks"],
                "Unknown coverage disappeared after version-only changes")

        # The paired CLI report must be derived from the exact same admitted
        # JSON bytes that were evaluated, not a second file read or file name.
        command = [str(exe), "sca-retest", "--case", CASE, "--before", str(before),
                   "--after", str(after), "--osv", str(archive)]
        run = subprocess.run(command, capture_output=True, timeout=30)
        require(run.returncode == 0 and MARKER.encode() not in run.stdout + run.stderr,
                "Packaged paired retest failed or leaked raw evidence")
        paired = json.loads(run.stdout)
        digest = hashlib.sha256(b"auditglass-osv-admitted-json-v1\0")
        for _, payload in reversed(entries):
            digest.update(len(payload).to_bytes(8, "big"))
            digest.update(payload)
        require(paired["before_lock_sha256"] == hashlib.sha256(before.read_bytes()).hexdigest()
                and paired["after_lock_sha256"] == hashlib.sha256(after.read_bytes()).hexdigest()
                and paired["advisory_stream_sha256"] == digest.hexdigest(),
                "Paired evidence fingerprints differ from independent reference")
        require(paired["before"] == zip_report and paired["after"] == patched_report
                and paired["not_observed_after"] == 5 and paired["added_matches"] == 0
                and paired["retained_matches"] == 0
                and paired["selected_ecosystem_data_present"]
                and paired["lock_bytes_changed"], "Paired retest did not preserve the two audited reports")
        # No matches is not the same as absent selected-ecosystem data.
        wrong = root / "wrong-feed.json"
        wrong.write_bytes(encoded(advisory(AD_OTHER, CORE, versions=["1.2.3"], ecosystem="PyPI")))
        other = root / "unrelated-feed.json"
        other.write_bytes(encoded(advisory(AD_OTHER, "unrelated-fixture", versions=["1.2.3"])))
        for feed, present in [(wrong, False), (other, True)]:
            run = subprocess.run(command[:-1] + [str(feed)], capture_output=True, timeout=30)
            require(run.returncode == 0, "Retest zero-match coverage control failed")
            pair = json.loads(run.stdout)
            require(pair["selected_ecosystem_data_present"] == present
                    and pair["not_observed_after"] == 0 and pair["added_matches"] == 0,
                    "Retest conflated unavailable ecosystem coverage and unrelated data")

        # A malformed database must not silently become an empty clean report.
        malformed = root / "malformed.json"
        malformed.write_text('{"id":"' + MARKER + '","id":"duplicate"}', encoding="utf-8")
        rejected = subprocess.run([str(exe), "sca", "--case", CASE, "--lock", str(before),
                                   "--osv", str(malformed)], capture_output=True, timeout=30)
        require(rejected.returncode != 0 and not rejected.stdout and MARKER.encode() not in rejected.stderr,
                "Malformed OSV JSON was accepted or raw error content leaked")

        verify_transition_matrix(exe, root)

    print("SCA acceptance: 13 locked records, 10 known package/version pairs, 5 exact matches -> 0 after synthetic version changes; 1 unknown lock row and 1 unsupported check retained. JSON object/array, directory and deflated ZIP matched expected evidence.")


if __name__ == "__main__":
    main()
