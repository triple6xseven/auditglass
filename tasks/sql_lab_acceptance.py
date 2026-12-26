"""One-shot HTTP + SQLite regression on a closed set of benign fixtures.

This is not a scanner, exploit harness, or standalone server. It starts a
loopback-only listener on an OS-assigned port, sends its own finite test set,
and closes the listener and in-memory database before creating a sanitized
receipt. It accepts no targets, SQL, arbitrary queries, or configurable hosts.
"""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from enum import Enum
from pathlib import Path
import sqlite3
import subprocess
import threading
from urllib.parse import parse_qsl, urlencode, urlsplit


class LabFailure(Exception):
    """Static error only; never includes input, SQL, or network paths."""


def require(condition, message):
    # Explicit checks still run with Python optimization enabled.
    if not condition:
        raise LabFailure(message)


class Fixture(Enum):
    PLAIN = ("plain_match", "Sample Alex", 2)
    APOSTROPHE = ("ordinary_apostrophe", "Sample O'Connor", 1)
    UNICODE = ("unicode_match", "Sample Łucja", 1)
    ABSENT = ("plain_absent", "Sample Morgan", 0)

    @property
    def label(self):
        return self.value[0]

    @property
    def text(self):
        return self.value[1]

    @property
    def count(self):
        return self.value[2]


# The raw HTTP parameter is ONLY used as a lookup key. A match yields a fixed
# Enum member; neither endpoint can pass arbitrary caller strings into SQL.
ADMITTED = {fixture.text: fixture for fixture in Fixture}
ENDPOINTS = {"/constructed": "constructed", "/parameterized": "parameterized"}
QUERY_TIMEOUT = 3.0
MAX_REQUEST_TARGET = 256
MAX_REPLY_BYTES = 1024


class FixtureDatabase:
    def __init__(self):
        self.lock = threading.Lock()
        self.attempts = {"constructed": 0, "parameterized": 0}
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        try:
            self.conn.execute("CREATE TABLE fixture_names (name TEXT NOT NULL)")
            self.conn.executemany(
                "INSERT INTO fixture_names (name) VALUES (?)",
                [(fixture.text,) for fixture in Fixture for _ in range(fixture.count)],
            )
            self.conn.commit()
            # This database is read-only throughout the HTTP test.
            self.conn.execute("PRAGMA query_only = ON")
        except Exception:
            self.conn.close()
            raise

    def snapshot(self):
        with self.lock:
            return dict(self.attempts)

    def lookup(self, mode, fixture):
        if mode not in self.attempts or not isinstance(fixture, Fixture):
            raise LabFailure("internal fixture admission failed")
        with self.lock:
            self.attempts[mode] += 1
            if mode == "constructed":
                # Intentionally incorrect quoting for ordinary fixture names.
                # The finite Enum above is the ONLY possible text source, and
                # all rows are synthetic. Do not lift this restriction.
                row = self.conn.execute(
                    "SELECT COUNT(*) FROM fixture_names WHERE name = '" + fixture.text + "'"
                ).fetchone()
            else:
                row = self.conn.execute(
                    "SELECT COUNT(*) FROM fixture_names WHERE name = ?", (fixture.text,)
                ).fetchone()
            return row[0]

    def close(self):
        with self.lock:
            self.conn.close()


class LocalFixtureServer(ThreadingHTTPServer):
    daemon_threads = False
    allow_reuse_address = False

    def __init__(self, database):
        self.database = database
        # Always local, always an ephemeral OS-assigned port. No command-line
        # bind address or port is permitted, and no server mode is exposed.
        super().__init__(("127.0.0.1", 0), FixtureHandler)

    def handle_error(self, _request, _client_address):
        # Base class may print a traceback. Never echo connection/input data.
        pass


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "AuditGlassFixture"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(QUERY_TIMEOUT)

    def log_message(self, _format, *_args):
        # The default access log contains the request target and its query.
        pass

    def reply(self, status, value):
        body = json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def send_error(self, code, _message=None, _explain=None):
        # Protocol failures (including unsupported methods) are also static.
        self.reply(code, {"error": "protocol_error"})

    def do_GET(self):
        if len(self.path) > MAX_REQUEST_TARGET:
            self.reply(400, {"error": "not_admitted"})
            return
        try:
            target = urlsplit(self.path)
            if target.scheme or target.netloc or target.fragment or target.path not in ENDPOINTS:
                self.reply(400, {"error": "not_admitted"})
                return
            pairs = parse_qsl(
                target.query, keep_blank_values=True, strict_parsing=True,
                max_num_fields=1, encoding="utf-8", errors="strict",
            )
        except (ValueError, UnicodeError):
            self.reply(400, {"error": "not_admitted"})
            return
        if len(pairs) != 1 or pairs[0][0] != "name":
            self.reply(400, {"error": "not_admitted"})
            return
        admitted = ADMITTED.get(pairs[0][1])
        if admitted is None:
            self.reply(400, {"error": "not_admitted"})
            return
        mode = ENDPOINTS[target.path]
        try:
            count = self.server.database.lookup(mode, admitted)
        except sqlite3.OperationalError:
            # SQLite diagnostics can contain SQL fragments: do not surface them.
            self.reply(422 if mode == "constructed" else 500, {"error": "query_error"})
            return
        except sqlite3.Error:
            self.reply(500, {"error": "database_error"})
            return
        self.reply(200, {"count": count})


def ask_local(port, endpoint, query):
    """Direct bounded HTTP request. No proxy lookup, redirects, or user host."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=QUERY_TIMEOUT)
    try:
        conn.request("GET", endpoint + "?" + query, headers={"Connection": "close"})
        reply = conn.getresponse()
        require(reply.getheader("Content-Type") == "application/json", "unexpected reply type")
        raw = reply.read(MAX_REPLY_BYTES + 1)
        require(len(raw) <= MAX_REPLY_BYTES, "fixture response exceeded its limit")
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            raise LabFailure("fixture response was not JSON") from None
        return reply.status, body
    finally:
        conn.close()


def query_for(fixture):
    return urlencode({"name": fixture.text}, encoding="utf-8", errors="strict")


def observed_count(status, body, expected):
    return (
        status == 200 and isinstance(body, dict)
        and set(body) == {"count"} and type(body["count"]) is int
        and body["count"] == expected
    )


def sanitized_observation(status, body):
    # Construct the receipt from fixed keys and numeric values; do not copy any
    # arbitrary strings from the HTTP response, even if a fixture regresses.
    if status == 200:
        return {"status": status, "count": body["count"]}
    require(body == {"error": "query_error"}, "unexpected constructed error")
    return {"status": status, "outcome": "query_error"}


def exercise(server, database, checker=None):
    port = server.server_address[1]
    require(server.server_address[0] == "127.0.0.1" and port > 0, "listener was not loopback")
    cases = []
    constructed_matches = 0
    constructed_errors = 0
    parameterized_matches = 0

    for fixture in Fixture:
        query = query_for(fixture)
        constructed = ask_local(port, "/constructed", query)
        bound = ask_local(port, "/parameterized", query)
        if fixture is Fixture.APOSTROPHE:
            require(
                constructed == (422, {"error": "query_error"}),
                "ordinary apostrophe did not reproduce the expected construction error",
            )
            constructed_errors += 1
        else:
            require(observed_count(*constructed, fixture.count), "constructed fixture count mismatch")
            constructed_matches += 1
        require(observed_count(*bound, fixture.count), "parameterized fixture count mismatch")
        parameterized_matches += 1
        cases.append({
            "case": fixture.label,
            "expected_count": fixture.count,
            "constructed": sanitized_observation(*constructed),
            "parameterized": sanitized_observation(*bound),
        })

    # Rejection must occur BEFORE touching either SQL query path, not merely
    # result in a zero-row lookup or database error.
    prior = database.snapshot()
    unlisted = urlencode({"name": "Sample Unlisted"})
    rejected = 0
    for endpoint in ENDPOINTS:
        for query in [unlisted, "", "name=Sample+Alex&name=Sample+Morgan"]:
            require(
                ask_local(port, endpoint, query) == (400, {"error": "not_admitted"}),
                "an unadmitted request was not rejected",
            )
            require(database.snapshot() == prior, "unadmitted request reached a query")
            rejected += 1
    require(
        prior == {"constructed": len(Fixture), "parameterized": len(Fixture)},
        "unexpected query-attempt count",
    )
    rust_checker = None
    if checker is not None:
        rust_checker = {}
        before = database.snapshot()
        for endpoint, key, expected, difference in [
            ("/constructed","constructed",[200,422,200,200],True),
            ("/parameterized","parameterized",[200,200,200,200],False),
        ]:
            run = subprocess.run(
                [str(checker), "--i-own-target", "--url",
                 f"http://127.0.0.1:{port}{endpoint}", "--parameter", "name"],
                capture_output=True, timeout=16,
            )
            require(run.returncode == 0, "Rust SQL input checker failed")
            try:
                result = json.loads(run.stdout)
            except (ValueError, UnicodeError):
                raise LabFailure("Rust checker did not emit JSON") from None
            statuses = [case["status"] for case in result["cases"]]
            require(statuses == expected and result["input_handling_differs"] is difference,
                    "Rust checker differential did not match actual SQLite endpoint")
            rust_checker[key] = {"statuses": statuses, "input_handling_differs": difference}
        require(database.snapshot() == {k:v+len(Fixture) for k,v in before.items()},
                "Rust checker sent an unexpected number of database requests")
    return {
        "schema": 1,
        "kind": "auditglass.sql-lab-acceptance",
        "scope": {
            "transport": "loopback_http",
            "database": "sqlite_memory",
            "admission": "fixed_benign_fixtures_only",
            "data": "synthetic_counts_only",
        },
        "cases": cases,
        "rust_checker": rust_checker,
        "summary": {
            "fixture_cases": len(Fixture),
            "http_requests": 2 * len(Fixture) + rejected + (2 * len(Fixture) if checker else 0),
            "query_attempts": sum(database.snapshot().values()),
            "constructed_expected_counts": constructed_matches,
            "constructed_ordinary_input_errors": constructed_errors,
            "parameterized_expected_counts": parameterized_matches,
            "unadmitted_rejected_before_query": rejected,
        },
        "evidence": {
            "ordinary_input_construction_error_observed": True,
            "parameterized_fixture_counts_preserved": True,
            "exploitability": "not_assessed",
        },
        "limitations": [
            "The tested construction error demonstrates an ordinary-input correctness defect and unsafe construction risk, not confirmed exploitable SQL injection.",
            "Only fixed benign fixtures were admitted; no exploit payloads or arbitrary inputs reached SQL.",
            "Results apply only to this ephemeral synthetic fixture, not an external system.",
        ],
    }


def run_lab(checker=None):
    database = FixtureDatabase()
    try:
        with LocalFixtureServer(database) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
            thread.start()
            try:
                return exercise(server, database, checker)
            finally:
                server.shutdown()
                thread.join(timeout=QUERY_TIMEOUT)
                require(not thread.is_alive(), "fixture server did not stop")
    finally:
        database.close()


def main():
    parser = argparse.ArgumentParser(description="Run the finite local SQL correctness fixture.")
    parser.add_argument("--output", required=True, help="New local receipt JSON file (never overwritten).")
    parser.add_argument("--checker", type=Path, help="Optional explicitly selected packaged AuditGlass SQL checker executable.")
    args = parser.parse_args()
    output = args.output
    if "://" in output or output.startswith(("//", "\\\\")):
        parser.error("output must be a local path")
    try:
        receipt = run_lab(args.checker.resolve(strict=True) if args.checker else None)
        # Explicit output only, after the listener and database are closed.
        with Path(output).open("x", encoding="utf-8", newline="\n") as file:
            file.write(json.dumps(receipt, sort_keys=True, indent=2, ensure_ascii=True) + "\n")
    except LabFailure as exc:
        # Only internal static LabFailure messages reach this output.
        raise SystemExit("SQL lab failed: " + str(exc)) from None
    except (OSError, sqlite3.Error, http.client.HTTPException):
        raise SystemExit("SQL lab failed: local fixture or receipt I/O error") from None
    summary = receipt["summary"]
    print(
        f"SQL lab passed: {summary['fixture_cases']} fixed fixtures, "
        f"{summary['query_attempts']} SQL attempts, "
        f"{summary['constructed_ordinary_input_errors']} ordinary-input construction error, "
        f"{summary['parameterized_expected_counts']}/{summary['fixture_cases']} bound counts correct, "
        f"{summary['unadmitted_rejected_before_query']} unadmitted requests rejected before SQL; "
        "exploitability not assessed."
    )


if __name__ == "__main__":
    main()
