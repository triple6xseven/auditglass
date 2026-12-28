"""Owned, read-only HTTPS fixture for defensive security contract regression.

Run: python tasks/owned_https_lab.py serve
Verify: python tasks/owned_https_lab.py verify --receipt lab-receipt.json

Python standard library plus an existing OpenSSL command-line executable.
No package install, external target, external listener, or production data.
"""
import argparse
import contextlib
import hmac
import http.client
import json
import pathlib
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DOMAIN = "auditglass.test"
LOOPBACK = "127.0.0.1"
CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
SUMMARY = b'{"message":"synthetic-summary"}'

# Reference expectations, deliberately separate from the server's logic.
CONTRACT = {
    "/": {"anonymous": 200, "reader": 200, "admin": 200},
    "/api/account": {"anonymous": 401, "reader": 200, "admin": 200},
    "/api/admin-summary": {"anonymous": 401, "reader": 403, "admin": 200},
}


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "AuditGlassFixture"
    sys_version = ""

    def log_message(self, *_):
        # Never log Authorization headers or session tokens.
        pass

    def role(self):
        values = self.headers.get_all("Authorization", [])
        if len(values) != 1 or len(values[0]) > 128:
            return "anonymous"
        # Generated, ASCII-only synthetic tokens; never trust a role name
        # supplied in an HTTP header.
        try:
            supplied = values[0].encode("ascii")
        except UnicodeEncodeError:
            return "anonymous"
        for role, token in self.server.tokens.items():
            if hmac.compare_digest(supplied, ("Bearer " + token).encode("ascii")):
                return role
        return "anonymous"

    def respond(self, status, body, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def serve_readonly(self):
        port = self.server.server_address[1]
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1 or hosts[0] not in (f"{LOOPBACK}:{port}", f"{DOMAIN}:{port}"):
            self.respond(400, b'{"error":"host-not-admitted"}')
            return
        if self.path == "/":
            self.respond(
                200,
                b"<html lang='en'><title>AuditGlass owned fixture</title>"
                b"<h1>AuditGlass owned fixture</h1><p>Synthetic HTTPS lab.</p></html>",
                "text/html; charset=utf-8",
            )
            return
        if self.path not in ("/api/account", "/api/admin-summary"):
            self.respond(404, b'{"error":"not-found"}')
            return
        role = self.role()
        if role == "anonymous":
            self.respond(401, b'{"error":"authentication-required"}')
        elif self.path == "/api/admin-summary" and role != "admin":
            self.respond(403, b'{"error":"forbidden"}')
        else:
            self.respond(200, SUMMARY)

    def do_GET(self):
        self.serve_readonly()

    def do_HEAD(self):
        self.serve_readonly()


class FixtureServer(ThreadingHTTPServer):
    daemon_threads = True

    def get_request(self):
        conn, address = super().get_request()
        conn.settimeout(4)
        try:
            return self.tls.wrap_socket(conn, server_side=True), address
        except (ssl.SSLError, OSError):
            conn.close()
            raise


@contextlib.contextmanager
def fixture(port):
    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError("OpenSSL command-line executable is required on PATH")
    with tempfile.TemporaryDirectory(prefix="auditglass-owned-tls-") as directory:
        cert = pathlib.Path(directory) / "cert.pem"
        key = pathlib.Path(directory) / "key.pem"
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=" + DOMAIN, "-addext",
             f"subjectAltName=DNS:{DOMAIN},IP:{LOOPBACK}",
             "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True, timeout=30,
        )
        with FixtureServer((LOOPBACK, port), FixtureHandler) as server:
            server.tokens = {role: secrets.token_urlsafe(24) for role in ("reader", "admin")}
            server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.tls.minimum_version = ssl.TLSVersion.TLSv1_2
            server.tls.load_cert_chain(cert, key)
            client = ssl.create_default_context(cafile=str(cert))
            client.minimum_version = ssl.TLSVersion.TLSv1_2
            yield server, cert, client


def observe(server, context, method, route, role):
    port = server.server_address[1]
    headers = {"Host": f"{DOMAIN}:{port}"}
    if role != "anonymous":
        headers["Authorization"] = "Bearer " + server.tokens[role]
    conn = http.client.HTTPSConnection(LOOPBACK, port, context=context, timeout=4)
    try:
        conn.connect()
        tls_version = conn.sock.version()
        conn.request(method, route, headers=headers)
        response = conn.getresponse()
        return response.status, response.reason, response.getheaders(), response.read(4096), tls_version
    finally:
        conn.close()


def rejects_certificate(server, client, hostname):
    try:
        with socket.create_connection(server.server_address, timeout=4) as conn:
            with client.wrap_socket(conn, server_hostname=hostname):
                return False
    except ssl.SSLCertVerificationError:
        return True


def write_new(path, data):
    if path is not None:
        with path.open("xb") as file:
            file.write(data)


def verify(args):
    with fixture(0) as (server, _cert, context):
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        checks = []
        public_headers = None
        try:
            for method in ("GET", "HEAD"):
                for route, roles in CONTRACT.items():
                    for role, expected in roles.items():
                        status, reason, headers, body, tls = observe(server, context, method, route, role)
                        fields = {name.lower(): value for name, value in headers}
                        checks.append({
                            "method": method, "route": route, "role": role,
                            "expected_status": expected, "observed_status": status,
                            "status_pass": status == expected,
                            "tls": tls,
                            "header_policy_pass": (
                                fields.get("cache-control") == "no-store"
                                and fields.get("content-security-policy") == CSP
                                and fields.get("x-content-type-options") == "nosniff"
                                and fields.get("x-frame-options") == "DENY"
                                and fields.get("referrer-policy") == "no-referrer"
                                and fields.get("strict-transport-security") == "max-age=31536000"
                            ),
                            "response_content_pass": (
                                body == b"" if method == "HEAD"
                                else (SUMMARY not in body if expected != 200
                                      else (body == SUMMARY if route != "/" else b"AuditGlass owned fixture" in body))
                            ),
                        })
                        if (method, route, role) == ("GET", "/", "anonymous"):
                            public_headers = (
                                f"HTTP/1.0 {status} {reason}\r\n"
                                + "".join(f"{name}: {value}\r\n" for name, value in headers)
                                + "\r\n"
                            ).encode("ascii")
            # The known private CA is admitted only by this client. No global
            # trust changes and no certificate verification bypass.
            wrong_name = rejects_certificate(server, context, "other.test")
            untrusted = rejects_certificate(server, ssl.create_default_context(), DOMAIN)
        finally:
            server.shutdown()
            worker.join(timeout=5)

    passed = sum(
        item["status_pass"] and item["header_policy_pass"] and item["response_content_pass"]
        and item["tls"] in ("TLSv1.2", "TLSv1.3")
        for item in checks
    )
    receipt = {
        "schema": 1, "fixture": DOMAIN, "bind": LOOPBACK,
        "http_contracts_passed": passed, "http_contracts_total": len(checks),
        "wrong_hostname_rejected": wrong_name,
        "untrusted_certificate_rejected": untrusted,
        "checks": checks,
        "coverage": "Fixed synthetic regression only, not a vulnerability assessment or certification.",
    }
    write_new(args.receipt, (json.dumps(receipt, indent=2) + "\n").encode())
    if public_headers is not None:
        write_new(args.headers_out, public_headers)
    print(json.dumps({key: value for key, value in receipt.items() if key != "checks"}, indent=2))
    return 0 if passed == len(checks) and wrong_name and untrusted else 1


def serve(args):
    with fixture(args.port) as (server, cert, _client):
        port = server.server_address[1]
        print(f"HTTPS: https://{LOOPBACK}:{port}/", flush=True)
        print(f"Certificate: {cert}", flush=True)
        print("Synthetic session tokens, valid only while this process runs:", flush=True)
        for role, token in server.tokens.items():
            print(f"{role}: {token}", flush=True)
        print("Loopback-only; Ctrl+C to stop and remove the temporary certificate.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


def port_number(value):
    try:
        port = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("port must be an integer") from error
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be in 0..65535")
    return port


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    manual = modes.add_parser("serve", help="Run the fixed HTTPS fixture, loopback only")
    manual.add_argument("--port", type=port_number, default=8443, metavar="PORT")
    manual.set_defaults(run=serve)
    regression = modes.add_parser("verify", help="Run the fixed self-contained HTTPS regression")
    regression.add_argument("--receipt", type=pathlib.Path, help="New JSON report file")
    regression.add_argument("--headers-out", type=pathlib.Path, help="New public response header block")
    regression.set_defaults(run=verify)
    args = parser.parse_args()
    try:
        return args.run(args)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Fixture could not complete: {type(error).__name__}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
