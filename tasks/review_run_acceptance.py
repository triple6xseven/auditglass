"""Packaged explicit incremental offline review acceptance."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary=str(Path(sys.argv[1]).resolve())


def call(*args,code=0):
    p=subprocess.run([binary,*map(str,args)],capture_output=True,timeout=30)
    assert p.returncode==code,(p.returncode,p.stderr)
    return p.stdout


with tempfile.TemporaryDirectory(prefix="ag-repeat-review-") as directory:
    root=Path(directory)
    source=root/"local-private.py"
    docker=root/"Dockerfile"
    source.write_text('cur.execute("SELECT 1")\n',encoding="utf-8")
    docker.write_text("FROM scratch\nUSER 1000\n",encoding="utf-8")
    common=["review-run","--case","repeat","--input","src","source","python","-",source,
            "--input","config","config","dockerfile","-",docker]
    cold=root/"cold.json"
    warm=root/"warm.json"
    changed=root/"changed.json"
    failed=root/"failed.json"
    call(*common,"--output",cold)
    call(*common,"--reuse",cold,"--output",warm)
    c=json.loads(cold.read_bytes());w=json.loads(warm.read_bytes())
    assert (c["analyzed"],c["reused"],c["failed"])==(2,0,0)
    assert (w["analyzed"],w["reused"],w["failed"])==(0,2,0)
    assert [e["result"] for e in c["entries"]]==[e["result"] for e in w["entries"]]
    for forbidden in (b"local-private.py",b"SELECT 1",b"FROM scratch"):
        assert forbidden not in cold.read_bytes()
    # Same size and timestamp but different bytes: reanalyze only that slot.
    original=source.stat()
    source.write_text('cur.execute("SELECT 2")\n',encoding="utf-8")
    os.utime(source,ns=(original.st_atime_ns,original.st_mtime_ns))
    assert source.stat().st_size==original.st_size
    call(*common,"--reuse",warm,"--output",changed)
    ch=json.loads(changed.read_bytes())
    assert (ch["analyzed"],ch["reused"],ch["failed"])==(1,1,0)
    by_id={e["id"]:e for e in ch["entries"]}
    assert by_id["src"]["state"]=="analyzed" and by_id["config"]["state"]=="reused"
    assert by_id["src"]["fingerprint"]!=next(e for e in w["entries"] if e["id"]=="src")["fingerprint"]
    # Same normalized result can coexist with different input bytes.
    assert by_id["src"]["result"]==next(e for e in w["entries"] if e["id"]=="src")["result"]
    assert call("review-bundle","--run",cold)==call("review-bundle","--run",warm)
    old=root/"old-engine.json"
    ch["engine"]="0.0.0"
    old.write_text(json.dumps(ch),encoding="utf-8")
    rerun=json.loads(call(*common,"--reuse",old))
    assert (rerun["analyzed"],rerun["reused"],rerun["failed"])==(2,0,0)
    ch["engine"]=c["engine"]
    ch["analyzer_revision"]="0"*64
    old.write_text(json.dumps(ch),encoding="utf-8")
    rerun=json.loads(call(*common,"--reuse",old))
    assert (rerun["analyzed"],rerun["reused"],rerun["failed"])==(2,0,0)
    invalid=root/"bad-cache.json"
    ch["entries"][0]["fingerprint"]["sha256"]="invalid"
    invalid.write_text(json.dumps(ch),encoding="utf-8")
    call(*common,"--reuse",invalid,code=2)
    docker.unlink()
    call(*common,"--reuse",changed,"--output",failed,code=1)
    f=json.loads(failed.read_bytes())
    assert (f["analyzed"],f["reused"],f["failed"])==(0,1,1)
    assert next(e for e in f["entries"] if e["id"]=="config")["result"] is None
    call("review-bundle","--run",failed,code=2)
    print("Incremental review: cold 2 analyzed, warm 2 reused, same-size same-mtime change 1 analyzed, different engine 2 analyzed, missing file no stale result; bundle parity.")
