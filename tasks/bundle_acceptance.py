"""Packaged local evidence bundle checks. No live targets or source execution."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("binary")
parser.add_argument("--map-exe")
args = parser.parse_args()
binary = str(Path(args.binary).resolve())


def invoke(*argv, ok=True):
    process = subprocess.run([binary, *map(str, argv)], capture_output=True, timeout=30)
    assert (process.returncode == 0) == ok, process.stderr.decode(errors="replace")
    return process.stdout if ok else process.stderr


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


with tempfile.TemporaryDirectory(prefix="ag-evidence-bundle-") as directory:
    root = Path(directory)
    mapping = root / "site-map.json"
    if args.map_exe:
        markup = {
            "/": "<a href='/about'>about</a><a href='/app#/settings'>settings</a><a href='/missing'>missing</a>",
            "/about": "<a href='/'>root</a>",
            "/app#/settings": "<p>Settings</p>",
        }
        argv = [str(Path(args.map_exe).resolve()), "--origin", "https://example.invalid", "--entry", "/"]
        for i, (route, html) in enumerate(markup.items()):
            f = root / f"export-{i}.html"
            f.write_text(html, encoding="utf-8")
            argv.extend(["--page", route, str(f)])
        result = subprocess.run(argv, capture_output=True, check=True, timeout=20)
        mapping.write_bytes(result.stdout)
    else:
        def page(route, links, inbound):
            return {"route": route, "state": "parsed", "links": links,
                    "skipped_links": 0, "links_truncated": False, "base_unsupported": False,
                    "incoming": inbound, "reachable": True}
        mapping.write_text(json.dumps({
            "schema": 1, "entry": "/",
            "pages": [page("/", ["/about", "/app#/settings", "/missing"], 1),
                      page("/about", ["/"], 1), page("/app#/settings", [], 1)],
            "missing_exports": [{"route": "/missing", "linked_from": 1, "linked_from_reachable": True}],
            "edges": 4, "parsed": 3, "reachable_exports": 3,
            "cancelled": False, "all_observed_routes_supplied": False,
        }), encoding="utf-8")
    src = root / "private-source.py"
    source1 = root / "source1.json"
    source2 = root / "source2.json"
    src.write_text('cur.execute("SELECT 1")\n', encoding="utf-8")
    invoke("source-review", "--language", "python", "--source", src, "--output", source1)
    src.write_text("cur.execute(query)\n", encoding="utf-8")
    invoke("source-review", "--language", "python", "--source", src, "--output", source2)
    docker = root / "Dockerfile"
    config1 = root / "config1.json"
    config2 = root / "config2.json"
    docker.write_text("FROM scratch\nUSER 1000\n", encoding="utf-8")
    invoke("config-review", "--format", "dockerfile", "--input", docker, "--output", config1)
    docker.write_text("FROM example.invalid/image:latest\nUSER root\n", encoding="utf-8")
    invoke("config-review", "--format", "dockerfile", "--input", docker, "--output", config2)
    before = root / "before.json"
    after = root / "after.json"
    build = ["bundle-build", "--case", "fixture", "--map", mapping]
    invoke(*build, "--slot", "backend", "source", "/app#/settings", source1,
           "--slot", "image-b", "config", "-", config2,
           "--slot", "image-a", "config", "-", config1, "--output", before)
    invoke(*build, "--slot", "backend", "source", "/app#/settings", source2,
           "--slot", "image-a", "config", "-", config1,
           "--slot", "image-c", "config", "-", config2, "--output", after)
    archive = read_json(before)
    assert [s["id"] for s in archive["slots"]] == ["backend", "image-a", "image-b"]
    assert archive["slots"][0]["route"] == "/app#/settings"
    assert archive["map"]["summary"]["edges"] == 4
    assert archive["map"]["summary"]["missing_exports"] == 1
    assert archive["slots"][1]["summary"]["format"] == archive["slots"][2]["summary"]["format"] == "dockerfile"
    assert b"private-source.py" not in before.read_bytes() and b"SELECT 1" not in before.read_bytes()
    diff = json.loads(invoke("bundle-compare", "--before", before, "--after", after))
    assert diff["map"]["change"] == "unchanged"
    assert {s["id"]: s["change"] for s in diff["slots"]} == {
        "backend": "changed", "image-a": "unchanged", "image-b": "removed", "image-c": "added"}
    assert diff["changed"] == diff["added"] == diff["removed"] == diff["unchanged"] == 1
    # Slot label uniqueness, route provenance and aggregate consistency.
    invoke(*build, "--slot", "same", "source", "-", source1,
           "--slot", "same", "config", "-", config1, ok=False)
    invoke(*build, "--slot", "bad", "source", "/not-exported", source1, ok=False)
    bad_map = root / "bad-map.json"
    invalid = read_json(mapping)
    invalid["edges"] += 1
    bad_map.write_text(json.dumps(invalid), encoding="utf-8")
    invoke("bundle-build", "--case", "fixture", "--map", bad_map, ok=False)
    invalid = read_json(before)
    invalid["slots"][0]["result_sha256"] = "not-a-digest"
    bad = root / "bad-bundle.json"
    bad.write_text(json.dumps(invalid), encoding="utf-8")
    invoke("bundle-compare", "--before", before, "--after", bad, ok=False)
    print("Bundle: three distinct slots including two same-format configs; route association; exact per-slot compare; invalid map/digest/duplicates/routes rejected; no raw sources.")
