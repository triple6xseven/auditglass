# AuditGlass owned HTTPS fixture

A fixed, synthetic, read-only application for reproducing defensive security
contracts. It binds **only to 127.0.0.1** and never contacts an external
domain. It is not production software or a vulnerability assessment.

## Requirements

- Python 3 (tested with Python 3.12).
- An existing OpenSSL command-line executable on PATH (with support for
  `openssl req -addext`).
- No Python packages, Docker, database, external account, or system-wide
  certificate changes are required.

## Run it manually

From the repository root on Windows or Linux:

```text
python tasks/owned_https_lab.py serve
```

The service prints its local HTTPS address, temporary certificate filename and
two random synthetic reader/admin session tokens. The tokens are only for
this local process. They are never stored in a source file or a test receipt.
Use Ctrl+C to stop the server. Its temporary certificate and key are removed
on normal shutdown. If port 8443 is occupied, use `serve --port 0` to select
a free local port automatically.

For a trusted local public-page check, use the displayed certificate file
with a client that supports per-request CA trust. For example, with curl:

```text
curl --cacert "PATH_PRINTED_BY_SERVER" https://127.0.0.1:8443/
```

The certificate is deliberately not trusted by the operating system. Do not
disable certificate verification or install the fixture certificate globally.
The server has a test DNS identity, `auditglass.test`, but no public DNS
record or public hosting.

## Repeatable defensive checks

In a separate terminal, or instead of running the manual server:

```text
python tasks/owned_https_lab.py verify --receipt lab-receipt.json --headers-out lab-headers.txt
```

This starts its own ephemeral loopback server and shuts it down after the
checks. The receipt contains 18 fixed GET/HEAD contract results for three
routes and three roles, expected and actual status, TLS version and protective
header/content checks, and two local certificate identity/trust controls.
No credentials, source body, raw authorization header, or arbitrary target
parameter is exported.

The exported public response head can be opened in the existing AuditGlass
Audit workspace or used with the compiled CLI:

```text
auditglass audit --case OWNED-FIXTURE --headers lab-headers.txt --format json
```

The CLI must be available on PATH or invoked by its local executable path.
This offline import is distinct from Live Web Check, which uses ordinary
platform trust and will not automatically trust the fixture certificate.

Both output files must be new paths; the verifier refuses to overwrite an
existing file. Exit 0 means these specific contracts passed, 1 means a
contract differed, and 2 means the fixture could not complete. Results do
not prove general application security, exploitability, or complete coverage.
