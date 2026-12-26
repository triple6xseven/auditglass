"""Packaged local navigation inventory acceptance: own synthetic HTTP site."""
import http.server
import json
import subprocess
import sys
import threading
from collections import Counter

history = []
other_history = []


class Other(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        other_history.append(self.path)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_):
        pass


other = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Other)


class Site(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        history.append((self.path, self.headers.get("Cookie"), self.headers.get("Authorization")))
        root = (f'<a href="/a">A</a><a href="/b">B</a><a href="/a#top">dup</a>'
                f'<a href="/a?private=ignored">query</a><a href="http://127.0.0.1:{other.server_port}/outside">outside</a>'
                '<script>const s="<a href=/script>";</script><!-- <a href=/comment> -->'
                '<a href="/redirect">redirect</a><a href="/binary">binary</a>'
                '<a href="/base">base</a><a href="/oversize">oversize</a>'
                '<a href="/missing">missing</a><a href="/not-followed" rel="nofollow">skip</a>')
        pages = {
            "/": (200, "text/html; charset=utf-8", root.encode()),
            "/a": (200, "text/html", b"<a href='/leaf'>leaf</a><a href='/'>root</a>"),
            "/b": (200, "text/html", b"<a href='/leaf'>duplicate leaf</a>"),
            "/leaf": (200, "text/html", b"<p>done"),
            "/redirect": (302, "text/html", b"<a href='/wrong'>wrong</a>"),
            "/binary": (200, "application/json", b'{"value":"ignored"}'),
            "/base": (200, "text/html", b"<base href='https://example.invalid/'><a href='unresolved'>relative</a>"),
            "/oversize": (200, "text/html", b" " * (512 * 1024 + 1)),
            "/missing": (404, "text/html", b"<a href='/wrong'>wrong</a>"),
        }
        status, content_type, body = pages.get(self.path, (500, "text/plain", b"unexpected"))
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "synthetic_cookie=do_not_persist")
        if status == 302:
            self.send_header("Location", "/wrong")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
for server in (site, other):
    threading.Thread(target=server.serve_forever, daemon=True).start()


def run(*args, owned=True, ok=True):
    cmd = [sys.argv[1], "--port", str(site.server_port)]
    if owned:
        cmd.append("--i-own-target")
    p = subprocess.run([*cmd, *args], capture_output=True, timeout=40)
    assert (p.returncode == 0) == ok, p.stderr
    if ok:
        assert b"synthetic_cookie" not in p.stdout
        return json.loads(p.stdout)


try:
    run(owned=False, ok=False)
    run("--path", "/a?private=ignored", ok=False)
    assert not history and not other_history
    report = run()
    expected = ["/", "/a", "/b", "/redirect", "/binary", "/base", "/oversize", "/missing", "/leaf"]
    assert [p["path"] for p in report["pages"]] == expected, report
    states = {p["path"]: p["state"] for p in report["pages"]}
    assert states == {"/": "html", "/a": "html", "/b": "html", "/leaf": "html",
                      "/redirect": "http_status", "/binary": "non_html", "/base": "html",
                      "/oversize": "body_unavailable", "/missing": "http_status"}, states
    assert report["pages"][0]["skipped_links"] == 3
    assert report["pages"][5]["base_unsupported"]
    assert not report["traversal_exhausted"]
    assert not report["pending_paths"]
    assert Counter(path for path, _, _ in history) == Counter(expected)
    assert all(cookie is None and auth is None for _, cookie, auth in history)
    assert not other_history
    history.clear()
    shallow = run("--depth", "0")
    assert len(shallow["pages"]) == 1 and len(shallow["pending_paths"]) == 7
    assert len(history) == 1
    history.clear()
    bounded = run("--pages", "2")
    assert [p["path"] for p in bounded["pages"]] == ["/", "/a"]
    assert "/leaf" in bounded["pending_paths"] and len(history) == 2
    assert not other_history
    print("Local crawler: 9 unique actual GETs, exact BFS, query/external/redirect skipped, 404/non-HTML/oversize/base reported; depth/page caps verified; no credential headers.")
finally:
    for server in (site, other):
        server.shutdown()
        server.server_close()
