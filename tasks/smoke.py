"""Packaged-binary smoke, offline and synthetic, for both Windows and Linux CI."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

exe = pathlib.Path(sys.argv[1]).resolve(strict=True)
acceptance = pathlib.Path(sys.argv[2])
fixture = (
    "HTTP/1.1 200 OK\nContent-Type: text/html\n"
    "Set-Cookie: fixture=SYNTHETIC_SECRET_DO_NOT_REPORT\n\n"
)
with tempfile.TemporaryDirectory(prefix="AuditGlass тест ") as scratch:
    root = pathlib.Path(scratch)
    plain, bom, result = root / "plain.txt", root / "заголовки с BOM.txt", root / "отчёт.json"
    plain.write_bytes(fixture.encode("utf-8"))
    bom.write_bytes(b"\xef\xbb\xbf" + fixture.replace("\n", "\r\n").encode("utf-8"))
    command = [str(exe), "audit", "--case", "PACKAGED_SMOKE", "--headers"]
    a = subprocess.run(command + [str(plain)], check=True, capture_output=True, timeout=10)
    b = subprocess.run(command + [str(bom), "--output", str(result)], check=True, capture_output=True, timeout=10)
    report = result.read_bytes()
    if a.stdout != report or b.stdout or b"SYNTHETIC_SECRET_DO_NOT_REPORT" in report:
        raise SystemExit("Packaged smoke failed: encoding, output or redaction mismatch")
    repeat = subprocess.run(command + [str(bom), "--output", str(result)], capture_output=True, timeout=10)
    if repeat.returncode == 0 or result.read_bytes() != report:
        raise SystemExit("Packaged smoke failed: existing output was modified")
    def run(*args, expected=0):
        result = subprocess.run([str(exe), *map(str,args)], capture_output=True, timeout=10)
        if result.returncode != expected:
            raise SystemExit("Packaged smoke failed: command status mismatch")
        if b"SYNTHETIC_SECRET_DO_NOT_REPORT" in result.stdout + result.stderr:
            raise SystemExit("Packaged smoke failed: secret in output")
        return json.loads(result.stdout)
    fixed = root / "fixed.txt"
    fixed.write_bytes(fixture.replace("SYNTHETIC_SECRET_DO_NOT_REPORT", "SYNTHETIC_SECRET_DO_NOT_REPORT; Secure; HttpOnly; SameSite=Lax").encode())
    fixed_report = root / "after.json"
    subprocess.run(command + [str(fixed), "--output", str(fixed_report)], check=True, capture_output=True, timeout=10)
    comparison = run("compare","--before",result,"--after",fixed_report)
    if {r["id"] for r in comparison["not_observed"]} != {"cookie.httponly","cookie.samesite","cookie.secure"}:
        raise SystemExit("Packaged comparison did not show expected observations")
    receipt = run("receipt","--report",result)
    expected_hash = hashlib.sha256(report).hexdigest()
    if receipt["sha256"] != expected_hash or receipt["bytes"] != len(report):
        raise SystemExit("Packaged receipt mismatch")
    if run("verify","--report",result,"--sha256",expected_hash)["verified"] != True:
        raise SystemExit("Packaged verify failed")
    if run("verify","--report",fixed_report,"--sha256",expected_hash,expected=1)["verified"] != False:
        raise SystemExit("Packaged verify accepted modified report")
    # JSON serialization is Python canonical here; equality includes all native tool outputs.
    acceptance.write_bytes(json.dumps({"report":json.loads(report),"comparison":comparison,"receipt":receipt},sort_keys=True,separators=(",",":")).encode("utf-8")+b"\n")
print("Packaged smoke passed: CRLF, UTF-8 BOM, Cyrillic filename, no overwrite, redaction")

# Review the packaged binary's local cookie prefix policy without networking.
subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name("cookie_prefix_acceptance.py")), str(exe)],
               check=True, timeout=120)
