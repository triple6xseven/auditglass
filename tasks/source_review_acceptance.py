"""Packaged multilingual syntax-review acceptance. Fixtures are never executed."""
import json
import pathlib
import subprocess
import sys
import tempfile

exe = pathlib.Path(sys.argv[1]).resolve(strict=True)
fixtures = {
    "python": ("cursor.execute('SELECT 1')\ncursor.execute('SYNTHETIC_SOURCE_MARKER' + label)\n", 2),
    "javascript": ("db.query('SELECT 1');\ndb.query('SYNTHETIC_SOURCE_MARKER' + label);", 2),
    "typescript": ("const name: string = label; db.query('SELECT 1'); db.query('SYNTHETIC_SOURCE_MARKER' + name);", 2),
    "tsx": ("const node = <div>{db.query('SELECT 1')}{db.query('SYNTHETIC_SOURCE_MARKER' + label)}</div>;", 2),
    "java": ('class Fixture { void check() { db.executeQuery("SELECT 1"); db.executeQuery("SYNTHETIC_SOURCE_MARKER" + label); } }', 2),
    "php": ("<?php $db->query('SELECT 1'); $db->query('SYNTHETIC_SOURCE_MARKER' . $label);", 2),
}
with tempfile.TemporaryDirectory(prefix="AuditGlass source ") as scratch:
    root = pathlib.Path(scratch)
    for language, (text, expected) in fixtures.items():
        path = root / f"{language}.source"
        path.write_text(text, encoding="utf-8")
        run = subprocess.run([str(exe), "source-review", "--language", language,
                              "--source", str(path)], capture_output=True, timeout=10)
        if run.returncode != 0:
            raise SystemExit(f"Packaged syntax review failed for {language}")
        result = json.loads(run.stdout)
        if (result["language"] != language or not result["parse_complete"]
            or result["inspected_calls"] != expected
            or sorted(o["kind"] for o in result["observations"]) != ["dynamic-sql-construction", "literal-query"]):
            raise SystemExit(f"Packaged syntax review expectation failed for {language}")
        if b"SYNTHETIC_SOURCE_MARKER" in run.stdout + run.stderr:
            raise SystemExit("Packaged source marker disclosure")
    print("Packaged source review: all six explicit grammars parsed; 12 expected candidate syntax observations, no source output.")
