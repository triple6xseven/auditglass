"""Owned, read-only HTTPS fixture for defensive security contract regression.

Run: python tasks/owned_https_lab.py serve
Verify: python tasks/owned_https_lab.py verify --receipt lab-receipt.json

Python standard library plus an existing OpenSSL command-line executable.
No package install, external target, external listener, or production data.
"""
import argparse
import contextlib
import hashlib
import html
import http.client
import json
import pathlib
import secrets
import shutil
import socket
import ssl
import sqlite3
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DOMAIN = "auditglass.test"
LOOPBACK = "127.0.0.1"
CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
SESSION_TTL_SECONDS = 300
# Two independent organizations, each with a reader and an administrator.
ACCOUNTS = {
    ("north", "reader"): "North Reader R&D <demo> 'sample'",
    ("north", "admin"): "North Admin R&D <demo> 'sample'",
    ("south", "reader"): "South Reader R&D <demo> 'sample'",
    ("south", "admin"): "South Admin R&D <demo> 'sample'",
}
IDENTITIES = tuple(ACCOUNTS)
SUMMARIES = {"north": "North synthetic summary", "south": "South synthetic summary"}

# Reference expectations, deliberately separate from the server's logic.
CONTRACT = {
    "/": {"anonymous": 200, "reader": 200, "admin": 200},
    "/api/account": {"anonymous": 401, "reader": 200, "admin": 200},
    "/account": {"anonymous": 401, "reader": 200, "admin": 200},
    "/api/admin-summary": {"anonymous": 401, "reader": 403, "admin": 200},
}


class SessionStore:
    """Only token digests and bounded, time-limited state live on the server."""

    def __init__(self, clock):
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions = {}

    @staticmethod
    def digest(token):
        return hashlib.sha256(token.encode("ascii")).digest()

    def issue(self, tenant, role):
        if (tenant, role) not in IDENTITIES:
            raise ValueError("unsupported synthetic identity")
        with self._lock:
            now = self._clock()
            self._sessions = {key: value for key, value in self._sessions.items() if value[1] > now}
            if len(self._sessions) >= 8:
                raise RuntimeError("fixture session limit exceeded")
            token = secrets.token_urlsafe(24)
            self._sessions[self.digest(token)] = ((tenant, role), now + SESSION_TTL_SECONDS)
            return token

    def resolve(self, token):
        if not token.isascii() or not 1 <= len(token) <= 64:
            return None
        with self._lock:
            key = self.digest(token)
            session = self._sessions.get(key)
            if session is None:
                return None
            identity, expiry = session
            if self._clock() >= expiry:
                del self._sessions[key]
                return None
            return identity

    def revoke(self, token):
        with self._lock:
            self._sessions.pop(self.digest(token), None)


class AccountStore:
    """Synthetic SQLite records, read-only after initialization, no DB socket."""

    def __init__(self):
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._lock = threading.Lock()
        self._conn.execute("CREATE TABLE accounts (tenant TEXT NOT NULL, role TEXT NOT NULL, display TEXT NOT NULL, PRIMARY KEY (tenant, role))")
        self._conn.executemany("INSERT INTO accounts VALUES (?, ?, ?)",
                               [(tenant, role, display) for (tenant, role), display in ACCOUNTS.items()])
        self._conn.execute("CREATE TABLE summaries (tenant TEXT PRIMARY KEY, message TEXT NOT NULL)")
        self._conn.executemany("INSERT INTO summaries VALUES (?, ?)", SUMMARIES.items())
        self._conn.commit()
        self._conn.execute("PRAGMA query_only = ON")

    def get(self, identity):
        if identity not in IDENTITIES:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT display FROM accounts WHERE tenant = ? AND role = ?", identity
            ).fetchone()
        return row[0] if row is not None else None

    def get_summary(self, identity):
        if identity not in IDENTITIES or identity[1] != "admin":
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT message FROM summaries WHERE tenant = ?", (identity[0],)
            ).fetchone()
        return row[0] if row is not None else None

    def verify_read_only(self):
        # Internal contract check on this in-memory fixture, not an HTTP API.
        with self._lock:
            if self._conn.execute("PRAGMA query_only").fetchone() != (1,):
                return False
            try:
                self._conn.execute("UPDATE accounts SET display = display WHERE tenant = ? AND role = ?", ("north", "reader"))
            except sqlite3.OperationalError as error:
                return getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_READONLY
            return False

    def close(self):
        with self._lock:
            self._conn.close()


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "AuditGlassFixture"
    sys_version = ""

    def log_message(self, *_):
        # Never log Authorization headers or session tokens.
        pass

    def identity(self):
        values = self.headers.get_all("Authorization", [])
        if len(values) != 1 or len(values[0]) > 128:
            return None
        prefix = "Bearer "
        if not values[0].startswith(prefix):
            return None
        return self.server.sessions.resolve(values[0][len(prefix):])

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
        if status == 405:
            self.send_header("Allow", "GET, HEAD")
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
        if self.path not in ("/api/account", "/account", "/api/admin-summary"):
            self.respond(404, b'{"error":"not-found"}')
            return
        identity = self.identity()
        if identity is None:
            self.respond(401, b'{"error":"authentication-required"}')
        elif self.path == "/api/admin-summary" and identity[1] != "admin":
            self.respond(403, b'{"error":"forbidden"}')
        else:
            tenant, role = identity
            display = self.server.accounts.get(identity)
            if display is None:
                self.respond(503, b'{"error":"unavailable"}')
            elif self.path == "/account":
                safe_display = html.escape(display, quote=True)
                body = ("<html lang='en'><title>Account</title><p>" + safe_display + "</p></html>").encode()
                self.respond(200, body, "text/html; charset=utf-8")
            elif self.path == "/api/account":
                self.respond(200, json.dumps({"tenant": tenant, "role": role, "display": display}).encode())
            else:
                summary = self.server.accounts.get_summary(identity)
                if summary is None:
                    self.respond(503, b'{"error":"unavailable"}')
                else:
                    self.respond(200, json.dumps({"tenant": tenant, "message": summary}).encode())

    def do_GET(self):
        self.serve_readonly()

    def do_HEAD(self):
        self.serve_readonly()

    def method_not_allowed(self):
        self.respond(405, b'{"error":"read-only-application"}')

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = method_not_allowed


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
def fixture(port, clock=time.monotonic):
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
            server.sessions = SessionStore(clock)
            issued = {identity: server.sessions.issue(*identity) for identity in IDENTITIES}
            server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.tls.minimum_version = ssl.TLSVersion.TLSv1_2
            server.tls.load_cert_chain(cert, key)
            client = ssl.create_default_context(cafile=str(cert))
            client.minimum_version = ssl.TLSVersion.TLSv1_2
            server.accounts = AccountStore()
            try:
                yield server, cert, client, issued
            finally:
                server.accounts.close()


def observe(server, context, method, route, token=None):
    port = server.server_address[1]
    headers = {"Host": f"{DOMAIN}:{port}"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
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


# Fixed public security-header vocabulary of this synthetic application.
# The exporter does not accept a generic URL, arbitrary response field values,
# cookies or authentication data. Fail closed if its fixture changes shape.
CAPTURE_HEADER_VALUES = {
    "content-type": {"application/json", "text/html; charset=utf-8"},
    "strict-transport-security": {"max-age=31536000"},
    "x-content-type-options": {"nosniff"},
    "x-frame-options": {"DENY"},
    "referrer-policy": {"no-referrer"},
    "content-security-policy": {CSP},
    "cache-control": {"no-store"},
}
CAPTURE_IGNORED_FIELDS = {"server", "date", "content-length", "connection", "www-authenticate"}
CAPTURE_ROUTES = {"/": "home", "/api/account": "api-account", "/account": "account",
                  "/api/admin-summary": "admin-summary"}


def capture_response(status, headers):
    if not 200 <= status <= 599:
        raise RuntimeError("unexpected fixture response status")
    lines = [f"HTTP/1.0 {status}"]
    for name, value in headers:
        key = name.lower()
        if key in CAPTURE_IGNORED_FIELDS:
            continue
        if value not in CAPTURE_HEADER_VALUES.get(key, ()):
            raise RuntimeError("fixture capture field outside admitted vocabulary")
        # Preserve every selected occurrence and its observed value; do not
        # fill in missing fields or substitute expected values.
        lines.append(f"{key}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def export_captures(directory, captures):
    # No existing directory, files or symlinks are replaced. A failed write
    # may leave a partial new directory; a final manifest marks completion.
    directory.mkdir()
    records = []
    for label, route, identity, status, data in captures:
        filename = label + ".txt"
        write_new(directory / filename, data)
        records.append({"id": label, "file": filename, "route": route,
                        "identity": identity, "observed_status": status,
                        "sha256": hashlib.sha256(data).hexdigest()})
    manifest = {"schema": 1, "fixture": DOMAIN, "method": "GET", "count": len(records),
                "coverage": "Selected response headers from owned synthetic HTTPS fixture only; no response body or credentials.",
                "captures": records}
    write_new(directory / "manifest.json", (json.dumps(manifest, indent=2) + "\n").encode())


def content_matches(method, route, identity, expected, body):
    if method == "HEAD":
        return body == b""
    if expected != 200:
        return body == {
            401: b'{"error":"authentication-required"}',
            403: b'{"error":"forbidden"}',
        }.get(expected)
    if route == "/":
        return body == (b"<html lang='en'><title>AuditGlass owned fixture</title>"
                        b"<h1>AuditGlass owned fixture</h1><p>Synthetic HTTPS lab.</p></html>")
    tenant, role = identity
    # Independent reference documents, not calls to the database or renderer.
    label = {
        ("north", "reader"): "North Reader R&D <demo> 'sample'",
        ("north", "admin"): "North Admin R&D <demo> 'sample'",
        ("south", "reader"): "South Reader R&D <demo> 'sample'",
        ("south", "admin"): "South Admin R&D <demo> 'sample'",
    }[identity]
    if route in ("/api/account", "/api/admin-summary"):
        try:
            decoded = json.loads(body)
            if route == "/api/account":
                return decoded == {"tenant": tenant, "role": role, "display": label}
            summary = {"north": "North synthetic summary", "south": "South synthetic summary"}[tenant]
            return role == "admin" and decoded == {"tenant": tenant, "message": summary}
        except (ValueError, KeyError):
            return False
    if route == "/account":
        expected_text = {
            ("north", "reader"): "North Reader", ("north", "admin"): "North Admin",
            ("south", "reader"): "South Reader", ("south", "admin"): "South Admin",
        }[identity] + " R&amp;D &lt;demo&gt; &#x27;sample&#x27;"
        return body == ("<html lang='en'><title>Account</title><p>" + expected_text + "</p></html>").encode()
    return False


def verify(args):
    # Controlled monotonic clock for expiry boundaries, real HTTP transport.
    now = [0.0]
    with fixture(0, clock=lambda: now[0]) as (server, _cert, context, issued):
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        checks = []
        public_headers = None
        captures = []
        try:
            for method in ("GET", "HEAD"):
                for route, roles in CONTRACT.items():
                    for identity in (None, *IDENTITIES):
                        tenant, role = identity if identity else (None, "anonymous")
                        expected = roles[role]
                        status, reason, headers, body, tls = observe(server, context, method, route, issued.get(identity))
                        fields = {name.lower(): value for name, value in headers}
                        checks.append({
                            "method": method, "route": route, "tenant": tenant, "role": role,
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
                            "response_content_pass": content_matches(method, route, identity, expected, body),
                        })
                        if method == "GET" and args.capture_dir is not None:
                            label_identity = "anonymous" if identity is None else f"{tenant}-{role}"
                            label = CAPTURE_ROUTES[route] + "-" + label_identity
                            captures.append((label, route, label_identity, status,
                                             capture_response(status, headers)))
                        if (method, route, role) == ("GET", "/", "anonymous"):
                            public_headers = (
                                f"HTTP/1.0 {status} {reason}\r\n"
                                + "".join(f"{name}: {value}\r\n" for name, value in headers)
                                + "\r\n"
                            ).encode("ascii")
            def status_check(label, method, token, expected, identity=None):
                status, _, headers, body, _ = observe(server, context, method, "/api/account", token)
                fields = {name.lower(): value for name, value in headers}
                return {"id": label, "expected_status": expected, "observed_status": status,
                        "pass": status == expected and (
                            content_matches(method, "/api/account", identity, expected, body)
                            if expected != 405 else body == b'{"error":"read-only-application"}'
                        ) and (expected != 405 or fields.get("allow") == "GET, HEAD")}

            # Session administration is internal to the fixture. The HTTP
            # application has no endpoint for minting/revoking identities.
            now[0] = SESSION_TTL_SECONDS - 1
            lifecycle = [status_check("valid-before-expiry", "GET", issued[("north", "admin")], 200, ("north", "admin"))]
            server.sessions.revoke(issued[("north", "reader")])
            lifecycle.append(status_check("revoked-session", "GET", issued[("north", "reader")], 401))
            lifecycle.append(status_check("other-tenant-remains-valid", "GET", issued[("south", "reader")], 200, ("south", "reader")))
            now[0] = SESSION_TTL_SECONDS
            lifecycle.append(status_check("expiry-boundary", "GET", issued[("north", "admin")], 401))
            lifecycle.append(status_check("other-tenant-expiry", "GET", issued[("south", "reader")], 401))
            fresh = server.sessions.issue("south", "reader")
            lifecycle.append(status_check("new-session", "GET", fresh, 200, ("south", "reader")))
            methods = [status_check("read-only-post", "POST", fresh, 405),
                       status_check("read-only-options", "OPTIONS", fresh, 405)]
            database_read_only = server.accounts.verify_read_only()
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
        "schema": 3, "fixture": DOMAIN, "bind": LOOPBACK,
        "fixture_source_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        "database_read_only": database_read_only,
        "session_contracts": lifecycle,
        "method_contracts": methods,
        "http_contracts_passed": passed, "http_contracts_total": len(checks),
        "wrong_hostname_rejected": wrong_name,
        "untrusted_certificate_rejected": untrusted,
        "checks": checks,
        "coverage": "Fixed synthetic regression only, not a vulnerability assessment or certification.",
    }
    write_new(args.receipt, (json.dumps(receipt, indent=2) + "\n").encode())
    if public_headers is not None:
        write_new(args.headers_out, public_headers)
    if args.capture_dir is not None:
        export_captures(args.capture_dir, captures)
    print(json.dumps({key: value for key, value in receipt.items() if key != "checks"}, indent=2))
    return 0 if (
        passed == len(checks) and wrong_name and untrusted and database_read_only
        and all(check["pass"] for check in lifecycle + methods)
    ) else 1


def serve(args):
    with fixture(args.port) as (server, cert, _client, issued):
        port = server.server_address[1]
        print(f"HTTPS: https://{LOOPBACK}:{port}/", flush=True)
        print(f"Certificate: {cert}", flush=True)
        print("Synthetic session tokens, expire after 300 seconds:", flush=True)
        for (tenant, role), token in issued.items():
            print(f"{tenant}/{role}: {token}", flush=True)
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
    regression.add_argument("--capture-dir", type=pathlib.Path, help="New directory of fixed synthetic GET response captures")
    regression.set_defaults(run=verify)
    args = parser.parse_args()
    try:
        return args.run(args)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Fixture could not complete: {type(error).__name__}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
