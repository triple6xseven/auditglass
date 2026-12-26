"""Packaged-binary smoke, offline and synthetic, for both Windows and Linux CI."""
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
    acceptance.write_bytes(report)
print("Packaged smoke passed: CRLF, UTF-8 BOM, Cyrillic filename, no overwrite, redaction")
