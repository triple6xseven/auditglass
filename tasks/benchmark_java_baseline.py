"""Developer-only offline quality measurement on OWASP Benchmark Java 1.2.

Never starts the application, sends requests, or executes its Java files.
Only aggregate results are emitted. Candidate observations are not findings.
"""
import argparse
import collections
import csv
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time

LABEL_SHA256 = "1809f6a690c6cf7dd6685df6ebe2eef8fe3ca93d19a7ca0ce45987ca4f5d78e1"


def evaluate(binary: Path, corpus: Path) -> dict:
    label_file = corpus / "expectedresults-1.2.csv"
    if hashlib.sha256(label_file.read_bytes()).hexdigest() != LABEL_SHA256:
        raise ValueError("unexpected reference label version")
    with label_file.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.reader(stream))[1:]
    if len(rows) != 2740:
        raise ValueError("unexpected reference case count")
    source_dir = corpus / "src/main/java/org/owasp/benchmark/testcode"
    tally = collections.Counter()
    excluded = collections.Counter()
    seen = set()
    started = time.monotonic()
    for name, category, expected, cwe in rows:
        if not re.fullmatch(r"BenchmarkTest[0-9]{5}", name) or name in seen:
            raise ValueError("invalid or duplicate reference case")
        seen.add(name)
        if category != "sqli":
            excluded[category] += 1
            continue
        if expected not in ("true", "false") or cwe != "89":
            raise ValueError("invalid SQL case label")
        truth = expected == "true"
        tally["positive" if truth else "negative"] += 1
        path = source_dir / (name + ".java")
        try:
            if not path.is_file() or path.is_symlink():
                raise ValueError("reference source unavailable")
            result = subprocess.run(
                [str(binary), "source-review", "--language", "java", "--source", str(path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=True,
            )
            report = json.loads(result.stdout)
            if report["language"] != "java" or report["parse_complete"] is not True:
                raise ValueError("incomplete report")
            observations = report["observations"]
            if not isinstance(observations, list):
                raise ValueError("invalid observations")
            kinds = {item["kind"] for item in observations}
            if not kinds <= {"dynamic-sql-construction", "literal-query", "unresolved-query"}:
                raise ValueError("unknown observation contract")
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
            tally["unavailable"] += 1
            continue
        tally["parsed"] += 1
        tally["observations"] += len(observations)
        if "unresolved-query" in kinds:
            tally["unresolved_cases"] += 1
        # These are deterministic origin descriptions, not vulnerability labels.
        # Keep the older kind-based proxies exactly comparable. No per-file
        # details, query values or source locations are emitted.
        local = [item for item in observations
                 if "immediately preceding single String initializer" in item["summary"]]
        tally["adjacent_literal_observations"] += sum(
            item["kind"] == "literal-query" for item in local)
        tally["adjacent_assembly_observations"] += sum(
            item["kind"] == "unresolved-query" for item in local)
        for label, decision in (
            ("any_candidate", bool(observations)),
            ("inline_assembly", "dynamic-sql-construction" in kinds),
        ):
            suffix = "tp" if truth and decision else "fn" if truth else "fp" if decision else "tn"
            tally[label + "_" + suffix] += 1
    if tally["positive"] != 272 or tally["negative"] != 232:
        raise ValueError("unexpected SQL reference population")
    scores = {}
    for label in ("any_candidate", "inline_assembly"):
        tp, fn, fp, tn = (tally[label + "_" + k] for k in ("tp", "fn", "fp", "tn"))
        complete = tally["parsed"] == 504
        tpr = tp / (tp + fn) if complete and tp + fn else None
        fpr = fp / (fp + tn) if complete and fp + tn else None
        scores[label] = {
            "tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "tpr": tpr, "fpr": fpr,
            "youden": tpr - fpr if tpr is not None and fpr is not None else None,
        }
    return {
        "reference": "OWASP Benchmark Java 1.2 / SQL only",
        "scope": "Offline informational candidate proxy, not OWASP-certified scanner score",
        "label_sha256": LABEL_SHA256,
        "positive": tally["positive"], "negative": tally["negative"],
        "parsed": tally["parsed"], "unavailable": tally["unavailable"],
        "all_reference_sql_cases_parsed": tally["parsed"] == 504,
        "observations": tally["observations"],
        "unresolved_cases": tally["unresolved_cases"],
        "adjacent_literal_observations": tally["adjacent_literal_observations"],
        "adjacent_assembly_observations": tally["adjacent_assembly_observations"],
        "excluded_categories": dict(sorted(excluded.items())),
        "scores": scores,
        "elapsed_seconds": round(time.monotonic() - started, 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("corpus", type=Path)
    args = parser.parse_args()
    result = evaluate(args.binary.resolve(strict=True), args.corpus.resolve(strict=True))
    print(json.dumps(result, indent=2))
    return 0 if result["all_reference_sql_cases_parsed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
