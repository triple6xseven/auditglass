"""Reproduce the local Cargo SCA result on two exact historical AuditGlass
lockfiles and the independently checked public OSV snapshot.

Never invokes Cargo, installs dependencies or contacts a target. Reports
only aggregate coverage and a digest of sorted match identities.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ARCHIVE = "29c7227de3a137f46ff7c30c778e337ee50fa648abc3b7a6952ee7f1b9f7d831"
EXPECTED = {
    # Old 0.16.1 lockfiles on 1af3563 before adding the Cargo parser.
    "88ed7154ae68b1d6eb3d6363d34fd889282c90a578491abff87e32c9da8dd5ae":
        (69, 68, 1, 0, "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"),
    "dd97728b1106aded2723752bb6fe10297b5e596418619c55c8627794d1bbb1d3":
        (479, 477, 2, 4, "908bdbdfc999822e7a5c489eb836700bfc9903c244be4cf1800fff439cfb5b6e"),
}


def digest(path: Path, limit: int) -> str:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("fixture is absent or out of bounds")
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
    return sha.hexdigest()


def evaluate(binary: Path, lock: Path, archive: Path) -> dict:
    lock_sha = digest(lock, 16 * 1024 * 1024)
    if lock_sha not in EXPECTED or digest(archive, 256 * 1024 * 1024) != ARCHIVE:
        raise ValueError("reference snapshot or lock version differs")
    expected = EXPECTED[lock_sha]
    result = subprocess.run(
        [str(binary), "sca", "--case", "reference-cargo", "--ecosystem", "cargo",
         "--lock", str(lock), "--osv", str(archive)],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=30
    )
    report = json.loads(result.stdout)
    rows = report["findings"]
    if report["schema"] != 2 or report["ecosystem"] != "crates.io":
        raise ValueError("unexpected report schema")
    if any(row["dev_only"] is not None for row in rows):
        raise ValueError("Cargo.lock cannot establish dependency kind")
    triples = sorted([row["package"].lower().replace("_", "-"),
                      row["version"], row["advisory_id"]] for row in rows)
    match_hash = hashlib.sha256(json.dumps(triples, ensure_ascii=True,
        separators=(",", ":")).encode()).hexdigest()
    actual = (report["lock_records"], report["unique_packages"],
              report["unknown_lock_records"], len(rows), match_hash)
    if actual != expected:
        raise ValueError("aggregate reference result differs")
    if report["informational_match_rows"] != expected[3]:
        raise ValueError("RustSec informational metadata differs")
    return {
        "lock_sha256": lock_sha,
        "archive_sha256": ARCHIVE,
        "records": report["lock_records"],
        "unique_registry_pairs": report["unique_packages"],
        "unknown_lock_records": report["unknown_lock_records"],
        "archive_records": report["database"]["records"],
        "selected_ecosystem_advisories": report["selected_ecosystem_advisories"],
        "relevant_advisories": report["relevant_advisories"],
        "unsupported_checks": report["unsupported_checks"],
        "invalid_advisories": report["invalid_advisories"],
        "withdrawn_advisories": report["withdrawn_advisories"],
        "advisory_match_rows": len(rows),
        "informational_match_rows": report["informational_match_rows"],
        "matched_triples_sha256": match_hash,
        "matches_independent_reference": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("lock", type=Path)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    print(json.dumps(evaluate(args.binary.resolve(strict=True),
        args.lock, args.archive), indent=2))
