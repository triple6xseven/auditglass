"""Packaged offline site map acceptance on exported HTML, no network."""
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="ag-site-map-") as temp, socket.socket() as sentinel:
    root = Path(temp)
    sentinel.bind(("127.0.0.1", 0))
    sentinel.listen()
    sentinel.setblocking(False)
    origin = f"http://127.0.0.1:{sentinel.getsockname()[1]}"
    # Fake sensitive strings are present only in synthetic exported input.
    exports = {
        "/": "<a href='/app#/home'>app</a><a href='/about'>about</a>"
             "<a href='/about#heading'>duplicate</a><a href='/missing'>missing</a>"
             "<a href='/about?secret=do-not-export'>query</a>"
             "<a href='https://outside.invalid/x'>external</a>"
             "<script>const text='<a href=/not-a-link>';</script>",
        "/app#/home": "<a href='#/settings'>settings</a><a href='/'>root</a>"
                       "<input value='synthetic_private_value'>",
        "/app#/settings": "<a href='#/home'>home</a><a href='/missing'>missing</a>"
                          "<a href='/about' rel='nofollow'>about</a>",
        "/about": f"<a href='{origin}/'>root</a>",
        "/orphan": "<a href='/unknown'>unknown</a>",
    }
    inputs = []
    for i, (route, markup) in enumerate(exports.items()):
        file = root / f"private-export-{i}.html"
        file.write_text(markup, encoding="utf-8")
        inputs.append((route, str(file)))
    inputs.append(("/unavailable", str(root / "not-present.html")))

    def invoke(pairs, *, entry="/", ok=True):
        args=[sys.argv[1],"--origin",origin,"--entry",entry]
        for route,file in pairs:
            args.extend(["--page",route,file])
        result=subprocess.run(args,capture_output=True,timeout=20)
        assert (result.returncode==0)==ok, result.stderr
        if not ok:
            return
        for forbidden in (b"secret=",b"do-not-export",b"synthetic_private_value",b"private-export-",b"outside.invalid",origin.encode(),b"not-a-link"):
            assert forbidden not in result.stdout, forbidden
        return result.stdout

    raw=invoke(inputs)
    report=json.loads(raw)
    assert raw==invoke(list(reversed(inputs))), "selection order changed output"
    pages={p["route"]:p for p in report["pages"]}
    assert report["parsed"]==5 and len(pages)==6
    assert report["reachable_exports"]==4 and report["edges"]==10
    assert pages["/app#/home"]["links"]==["/app#/settings","/"]
    assert pages["/app#/settings"]["links"]==["/app#/home","/missing","/about"]
    assert pages["/"]["links"]==["/app#/home","/about","/missing"]
    assert pages["/about"]["incoming"]==2
    assert pages["/unavailable"]["state"]=="unavailable" and not pages["/unavailable"]["reachable"]
    assert not pages["/orphan"]["reachable"]
    assert report["missing_exports"]==[
        {"route":"/missing","linked_from":2,"linked_from_reachable":True},
        {"route":"/unknown","linked_from":1,"linked_from_reachable":False},
    ]
    assert not report["all_observed_routes_supplied"]
    invoke([inputs[0],inputs[0]],ok=False)
    invoke(inputs,entry="/not-selected",ok=False)
    try:
        conn,_=sentinel.accept()
    except BlockingIOError:
        pass
    else:
        conn.close()
        raise AssertionError("offline graph made a network connection")
    print("Offline HTML site map: six explicit files (five parsed), 10 edges, four reachable exports, hash routes distinct, missing/unavailable separated, order invariant, zero network.")
