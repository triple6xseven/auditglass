# AuditGlass owned HTTPS fixture

A fixed, synthetic, read-only application for reproducing defensive security
contracts. It binds **only to 127.0.0.1** and never contacts an external
domain. It is not production software or a vulnerability assessment.

## Requirements

- Python 3 (tested with Python 3.12).
- An existing OpenSSL command-line executable on PATH (with support for
  `openssl req -addext`).
- No Python packages, Docker, external database, external account, or system-wide
  certificate changes are required.

## Run it manually

From the repository root on Windows or Linux:

```text
python tasks/owned_https_lab.py serve
```

The service prints its local HTTPS address, temporary certificate filename and
four random synthetic session tokens: a reader and an administrator in each of two organizations (`north`, `south`). The tokens are only for
this local process and expire after 300 seconds. Restart the fixture for new
tokens. The server stores only token digests; no tokens are written to source
files or a test receipt.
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

## Protected application behavior

The in-memory SQLite account store contains four synthetic account records and two organization summaries.
The session binds both organization and role; the account primary key and
parameterized database query use both fields. The administrator summary
query is also organization-scoped and requires the administrator role. After
initialization, SQLite's query-only mode is enabled. There is no network
database listener, remote shell, SQL-command endpoint, or mutation API.

The protected HTML account view renders ordinary punctuation as escaped text,
with an enforcing CSP and no script dependencies. The JSON view returns only
the account associated with the authenticated organization and role. The fixture verifies
both expected access and expected denial. Session revocation and expiry are
tested through fixed local requests; no credentials are logged to the receipt.

## Repeatable defensive checks

In a separate terminal, or instead of running the manual server:

```text
python tasks/owned_https_lab.py verify --receipt lab-receipt.json --headers-out lab-headers.txt
```

This starts its own ephemeral loopback server and shuts it down after the
checks. The receipt contains 40 fixed GET/HEAD contract results for four routes and
five identities (anonymous and four authenticated identities), expected and actual status, TLS version and protective
header/content checks against exact independent reference documents, six session lifecycle controls using a controlled
clock, including independent revocation and expiry across organizations, two read-only HTTP-method controls, one internal SQLite read-only
contract, and two local certificate identity/trust controls. It uses
schema 3 and includes a SHA-256 of the fixture source, not a signature or proof of authenticity.
No credentials, source body, raw authorization header, or arbitrary target
parameter is exported.

The exported public response head can be opened in the existing AuditGlass
Audit workspace or used with the compiled CLI:

```text
auditglass audit --case OWNED-FIXTURE --headers lab-headers.txt --format json
```

The CLI must be available on PATH or invoked by its local executable path.
The Python source can also be inspected with AuditGlass Source Review. This
only identifies syntactic SQL call observations and is not proof of binding
semantics or exploitability. The separate runtime fixture checks address
its declared contracts.

This offline import is distinct from Live Web Check, which uses ordinary
platform trust and will not automatically trust the fixture certificate.

Both output files must be new paths; the verifier refuses to overwrite an
existing file. Exit 0 means these specific contracts passed, 1 means a
contract differed, and 2 means the fixture could not complete. Results do
not prove general application security, exploitability, or complete coverage.

## Multiple real fixture response captures

```text
python tasks/owned_https_lab.py verify --receipt lab-receipt.json --capture-dir lab-captures
```

This produces exactly 20 fixed synthetic GET response-header files (four
routes, five identities) and a final `manifest.json` listing SHA-256 digests,
labels and observed status codes. The exporter admits only the fixture's
known security-header vocabulary; no arbitrary URLs, cookies, credentials,
response bodies, or request fields are exported. Missing selected fields are
not filled in; new unrecognized fields or values cause export failure. The
output directory must be new. A partial directory without its final manifest
is not a completed export. This is intentionally not an arbitrary capture tool.

For the `web-evidence` CLI introduced in draft PR #9, supply selected files
with opaque synthetic labels, or all twenty; an explicit missing label is
also supported. Example from a shell in the repository root:

```text
auditglass web-evidence --case OWNED-FIXTURE --capture HOME lab-captures/home-anonymous.txt --capture ACCOUNT lab-captures/api-account-north-reader.txt --missing OTHER --output evidence.json
```

The fixture's separate 51 fixed regression controls remain the evidence for
its asserted authorization and isolation contract; response header reports
alone do not establish authorization, isolation or runtime exploitability.
