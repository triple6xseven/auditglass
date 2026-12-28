"""Offline, synthetic Set-Cookie policy declaration review. No HTTP requests."""
import json
import pathlib
import subprocess
import sys
import tempfile

EXE = pathlib.Path(sys.argv[1]).resolve(strict=True)
H = "cookie.host-prefix"
S = "cookie.secure-prefix"
PREFIXES = {H, S}
BASE = "HTTP/1.1 200 OK\nContent-Type: application/json\nStrict-Transport-Security: max-age=31536000\nX-Content-Type-Options: nosniff\n"
CASES = [
    ("valid-host", "__Host-NAME_CANARY=VALUE_CANARY; Secure; Path=/", set()),
    ("host-no-path", "__Host-NAME_CANARY=VALUE_CANARY; Secure", {H}),
    ("host-domain", "__Host-NAME_CANARY=VALUE_CANARY; Secure; Path=/; Domain=DOMAIN_CANARY.invalid", {H}),
    ("host-other-path", "__Host-NAME_CANARY=VALUE_CANARY; Secure; Path=/PATH_CANARY", {H}),
    ("host-no-secure", "__Host-NAME_CANARY=VALUE_CANARY; Path=/", {H}),
    ("host-case", "__hOsT-NAME_CANARY=VALUE_CANARY; Secure", {H}),
    ("host-duplicate-path", "__Host-NAME_CANARY=VALUE_CANARY; Secure; Path=/; Path=/", {H}),
    ("secure-valid", "__Secure-NAME_CANARY=VALUE_CANARY; Secure", set()),
    ("secure-missing", "__Secure-NAME_CANARY=VALUE_CANARY; HttpOnly", {S}),
    ("secure-case", "__sEcUrE-NAME_CANARY=VALUE_CANARY; HttpOnly", {S}),
    ("ordinary-name", "normal__Host-NAME_CANARY=VALUE_CANARY", set()),
    ("host-attribute-case", "__Host-NAME_CANARY=VALUE_CANARY; sEcUrE; pAtH=/", set()),
]
failures = 0
with tempfile.TemporaryDirectory(prefix="AuditGlass cookie prefix ") as temp:
    source = pathlib.Path(temp) / "headers.txt"
    for name, value, expected in CASES:
        source.write_text(BASE + f"Set-Cookie: {value}\n\n", encoding="utf-8")
        result = subprocess.run([str(EXE), "audit", "--case", "PREFIX-POLICY", "--headers", str(source), "--format", "json"],
                                capture_output=True, check=True, timeout=10)
        findings = json.loads(result.stdout)["findings"]
        actual = {f["id"] for f in findings} & PREFIXES
        if actual != expected or b"CANARY" in result.stdout + result.stderr:
            failures += 1
            print(f"FAIL {name}: expected {sorted(expected)}, observed {sorted(actual)}")
        else:
            print(f"PASS {name}")
print(f"Cookie prefix declaration contracts: {len(CASES) - failures}/{len(CASES)}")
raise SystemExit(bool(failures))
