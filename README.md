# AuditGlass
**v0.2.0 — local-first defensive web review and investigation evidence, written in Rust.**

AuditGlass turns operator-supplied, bounded evidence into deterministic reports. It does not connect to websites, inspect browser profiles, execute commands, exploit systems, capture credentials, or perform post-exploitation. Use evidence from systems you own or are authorized to review. A finding is a configuration or observation to investigate, not proof of compromise; an empty report is not a security certification.

## Quick start (Windows / Kali Linux)

Install Rust stable using the official [Rust installation guide](https://www.rust-lang.org/tools/install). The source targets Rust 1.85+ and edition 2024; the initial builds use Rust 1.101.0. In this directory:

```powershell
cargo build --locked --release
.\target\release\auditglass.exe audit --case DEMO --headers examples\headers.txt --browser examples\browser.json --indicators examples\indicators.txt --format json
.\target\release\auditglass.exe audit --case DEMO --headers examples\headers.txt --format html --output report.html
```

On Kali/Linux:

```sh
cargo build --locked --release
./target/release/auditglass audit --case DEMO --headers examples/headers.txt --browser examples/browser.json --indicators examples/indicators.txt --format json
```

CI is configured to compile and test on Windows and Linux and attach native executables to the successful workflow run. The project is MIT licensed.

## Implemented

- A pure, reusable library and thin CLI; deterministic versioned report schema.
- HTTP response security-configuration review: CSP, HSTS, content sniffing, framing, referrer policy and aggregate cookie flag observations. Give exactly one header block ending with a blank line, not a body, a HAR, or a redirect sequence. Cookie names and values are not copied into results.
- Manually supplied, anonymized browser security counters: secure context, mixed content, insecure form destinations, third-party scripts and cookie use. No browser profile access or extension installation.
- Offline normalization and deduplication of explicitly supplied IP addresses, ASCII domain names and SHA-256 indicators; no reputation verdicts and no parsing of arbitrary logs.
- JSON, standalone inert HTML, Markdown and CSV reports. CSV neutralizes spreadsheet formulas; HTML escapes content and has a restrictive CSP. Outputs intentionally omit raw header fields.
- Input budgets, static errors that do not echo user input, strict case IDs, refusal of nonregular files, duplicate option rejection, tests against synthetic data.

Reports go to standard output by default. Use `--output FILE` for direct UTF-8 output without a BOM (new files only), especially on PowerShell 5.1. UTF-8 input BOM and CRLF are accepted; UTF-16 exports are rejected. Use a user-chosen local output file and restrict the report audience: explicit IOC inputs are retained as normalized indicator strings. Do not input personal or secret material. Network-mounted drives and reparse points are outside the application's guarantees; choose trusted local files and directories. No claim is made that the tool can determine mount provenance or safely race an adversarial filesystem.

## Compare and verify local reports (v0.2)

```powershell
.\target\release\auditglass.exe audit --case DEMO --headers examples\headers.txt --advisories examples\advisories.json --output before.json
.\target\release\auditglass.exe audit --case DEMO --headers examples\headers.txt --output after.json
.\target\release\auditglass.exe compare --before before.json --after after.json
.\target\release\auditglass.exe receipt --report before.json --output receipt.json
.\target\release\auditglass.exe verify --report before.json --sha256 <digest-from-receipt>
```

- `compare` validates the version 1 JSON schema, requires the same case ID, returns only known rule IDs/severities and indicator change counts. It discards imported titles/details; unknown rule IDs and duplicate fields, rule IDs or indicators are rejected. **Not observed** does not mean resolved. A later report may cover different artifacts. **Unchanged** means only the matching rule ID and severity, not equal counts, detail, coverage, or security.
- `receipt` hashes exact bytes of a structurally valid AuditGlass report, including BOM and newlines; `verify` returns JSON with `verified` true (exit 0) or false (exit 1). Invalid reports or inputs fail with exit 2. A digest is useful for detecting a change only if the expected digest is separately trusted; it is not a signature, independent provenance, or proof of factual accuracy.
- `--advisories` compares a supplied local component inventory and advisory records by **exact** name/version equality. It reports aggregate counts by supplied severity, not confirmed vulnerabilities or exploitability. No online lookups, version ranges, target discovery, or arbitrary query execution. The sample advisory is fictional.
- Raw inputs retain the 2 MiB limit; imported JSON reports allow up to 12 MiB to accommodate typed-prefix and pretty-JSON expansion. All arrays and individual fields are bounded.

## Architecture

```
                  explicit operator-owned artifacts
                      | header block | inventory JSON | IOC list
                      v
             CLI / size + type admission (scope)
                      |
       +--------------+---------------+
       v              v               v
   HTTP headers    browser stats    IOC normalize
       +--------------+---------------+
                      v
       library: findings + normalized indicators
                      |
           deterministic Report schema v1
                      v
         JSON / Markdown / HTML / CSV (no active content)
```

The analysis graph is pure: no filesystem, network, shell, or OS-specific API inside the analysis modules. The CLI controls file I/O and byte budgets. Report renderers do **not** substitute for redaction: only the typed analyzer layer may create evidence; free-form input is never a finding detail. JSON serialization relies on serde instead of handwritten escaping. The snapshot/diff layer is separate from original analysis. SHA-256 uses RustCrypto sha2; a receipt is intentionally not an authentication mechanism. No global mutable state, unsafe code, or executor/runtime is required for these bounded synchronous workloads.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked --release
```

Tests include malformed headers, strict JSON shape, size limits, case identifiers, IOC canonicalization, injection-safe reports and black-box CLI tests over local synthetic fixtures. A dependency lockfile makes the build resolution reproducible. Cross-platform CI is the native Windows build gate.

## Roadmap — not yet implemented

- Local desktop UI, persistent case history and evidence attachments with explicit retention/consent controls.
- Import of signed, redacted reports from approved inventory and threat-intelligence providers; provenance and freshness tracked independently from severity.
- Optional bounded read-only enrichment against explicitly configured services, with operator review before any data leaves the machine.
- Policy-as-data diagnostics, reproducible regression benchmarks, signed release artifacts, software bill of materials, and independently reviewed safeguards.
- No arbitrary command or MCP execution, payload deployment, remote control, credential capture, exploitation automation, privilege escalation, or stealth/evasion.

For defensive header guidance, see the [OWASP Secure Headers Project](https://owasp.org/projects/secure-headers-project) and [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html). The implemented checks are intentionally limited heuristics, not an OWASP conformance claim.
