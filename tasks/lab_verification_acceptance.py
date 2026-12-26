"""Packaged local diagnostic-verification acceptance against controlled HTTP responses.

The listener is an ephemeral, owned numeric-loopback fixture. The AuditGlass
release executable must make exactly one HEAD request per selected endpoint;
the receipt stores only normalized diagnostic results, not paths or headers.
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

executable = pathlib.Path(sys.argv[1]).resolve(strict=True)
receipt = pathlib.Path(sys.argv[2])
requests = []

class Fixture(BaseHTTPRequestHandler):
    def do_HEAD(self):
        requests.append((self.command, self.path))
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if self.path == "/hardened":
            self.send_header("Strict-Transport-Security", "max-age=3600")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()

    def do_GET(self):
        requests.append((self.command, self.path))
        self.send_error(405)

    def log_message(self, *_):
        pass

server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
worker = threading.Thread(target=server.serve_forever, daemon=True)
worker.start()
try:
    with tempfile.TemporaryDirectory(prefix="AuditGlass verification ") as scratch:
        root = pathlib.Path(scratch)
        manifest = root / "lab.json"
        report = root / "report.json"
        manifest.write_text(json.dumps({
            "schema": 1,
            "case_id": "PACKAGED_LAB",
            "probes": [
                {"id": "weak-headers", "port": server.server_port, "path": "/weak",
                 "expected_status": 200, "expected_rules": [
                     "hsts.absent", "mime.nosniff", "doc.csp", "doc.framing", "doc.referrer-default"
                 ]},
                {"id": "hardened-headers", "port": server.server_port, "path": "/hardened",
                 "expected_status": 200, "expected_rules": []}
            ]
        }), encoding="utf-8")
        run = subprocess.run([str(executable), "--i-own-target", "--manifest", str(manifest),
                              "--output", str(report)], capture_output=True, timeout=30)
        if run.returncode != 0:
            raise SystemExit("Packaged lab verification did not match owned fixture expectations")
        data = report.read_bytes()
        parsed = json.loads(data)
        if parsed["matched"] != 2 or any(parsed[k] for k in ("mismatched", "partial", "errors", "cancelled")):
            raise SystemExit("Packaged verification state mismatch")
        if requests != [("HEAD", "/weak"), ("HEAD", "/hardened")]:
            raise SystemExit("Packaged verification made unexpected requests")
        if b"http://127.0.0.1" in data or b'"/weak"' in data or b'"/hardened"' in data:
            raise SystemExit("Raw endpoint leaked in verification report")
        with receipt.open("xb") as out:
            out.write(data)
        print("Packaged lab verification: exactly two HEAD requests, two diagnostic matches (not safety claims).")
finally:
    server.shutdown()
    server.server_close()
    worker.join(timeout=3)
