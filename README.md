# AuditGlass
**v0.18.0 — local-first defensive web review and investigation evidence, written in Rust.**

AuditGlass turns operator-supplied, bounded evidence into deterministic reports. The core CLI does not connect to websites; the desktop Live Web Check makes one explicitly authorized HEAD or GET (headers only), and Site Inventory maps HTML navigation on an owned local development instance. No browser profile inspection, credential capture, exploitation, arbitrary commands or post-exploitation. Use evidence from systems you own or are authorized to review. A finding is a configuration or observation to investigate, not proof of compromise; an empty report is not a security certification.

## A result you can reproduce

Use the [sample headers](examples/headers.txt) in the quick start below to generate a report without contacting a website. Change an input and [compare the two reports](#compare-and-verify-local-reports-v02) to see which rules differ. A missing observation does not establish that the issue was fixed.

## Quick start (Windows / Kali Linux)

Install Rust stable using the official [Rust installation guide](https://www.rust-lang.org/tools/install). The core source targets Rust 1.90+ and edition 2024; the initial builds use Rust 1.101.0. In this directory:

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

The [Windows and Linux verification run](https://github.com/triple6xseven/auditglass/actions/runs/52225472871) passed all six jobs. It built the CLI and desktop app, exercised synthetic native GUI and local fixtures, and compared the Windows and Linux CLI acceptance reports byte for byte. Download the build artifacts from the run; v0.18.0 is a source version, not a tagged release. The project is MIT licensed.

## Native desktop (v0.3)

The Rust native workbench is a separate crate, keeping core CLI builds independent of graphics and TLS dependencies.

```powershell
cargo build --locked --manifest-path desktop/Cargo.toml --release
.\desktop\target\release\auditglass-desktop.exe
```

On Linux run `./desktop/target/release/auditglass-desktop` (X11 or Wayland, an OpenGL-capable system; the native file chooser uses the desktop portal, and paths may be typed manually). Requires Rust 1.95+ for egui 0.38.1; the core CLI MSRV is 1.90 for the pinned Tree-sitter dependency. Four native themes derive palette concepts from the owner's ReflexCore and ZxcLagLab projects, with no imported C# or traffic-control code. The built-in synthetic demo needs no files.

- **Live Web Check:** one operator-approved HEAD or GET to an exact HTTPS URL, or numeric-loopback HTTP lab; verifies normal TLS, does not auto-follow redirects or retry, reads response headers only. No cookie store, credentials, proxy, query parameters, crawling or payloads. Captured cookie flags are aggregated without values. Server GET behavior may still have effects; choose HEAD and only authorized targets.
- **Site Inventory:** deterministic breadth-first navigation of linked HTML pages on an explicitly owned numeric loopback development server. Statuses, coverage, pending paths, and JSON export.
- **HTTP Workbench:** editable bounded local request/response text, static protocol observations, exact line diff, Base64 and percent transforms. Nothing edited is sent. No automatic raw text export, clipboard or persistence.
- **Asset Intelligence:** import owned service-observation JSON, search by exact label/port/transport, product substring and observation time, inspect counts and compare snapshots. This is not a global Shodan dataset, scanner or current-state proof.
- **Rule Catalog:** stable IDs and input-source descriptors; no dynamic arbitrary execution.

CLI equivalents:

```powershell
cargo run -- assets --inventory examples/assets.json --port 443
cargo run -- catalog
.\desktop\target\release\auditglass-webcheck.exe --i-own-target --url http://127.0.0.1:8080/
```

## SQL / CVE Review and Network Monitor (v0.4)

- **SQL source review:** local Python AST analysis with Tree-sitter. Detects candidate dynamic query construction at method calls, literal queries with separate binding parameters, and unresolved expressions, with line/byte-column references. It does not execute source, infer receiver types or data flow, or prove injection. The real local SQLite acceptance demonstrates an ordinary apostrophe handling defect in deliberately unsafe fixture construction, and correct counts with bound parameters.
- **Local SQL input checker:** four fixed benign ordinary names sent only to an explicitly authorized numeric loopback endpoint. Compares response statuses; no arbitrary payloads, body inspection, target discovery, redirects, repeat-on-error or credential forwarding. A status difference warrants source review; it is not confirmed SQLi.
- **CVE reference correlation:** import the local Exploit-DB metadata CSV (e.g. `files_exploits.csv` from an authorized installation), and explicitly supply CVEs. Exact matches, deduplication, record counts, supplied verification marker, last publish date; no code, payload, exploit titles, paths, or URLs are imported into results. The [official Exploit-DB manual](https://www.exploit-db.com/searchsploit) documents the CSV metadata index. Entries are not a vulnerability assessment of an asset. No automatic download of an exploit archive is implemented.
- **Network Monitor:** own-host Windows/Linux TCP/UDP socket metadata with explicit sampling (2s minimum while enabled), local/remote IP/port, protocol and observation timestamp. Uses OS socket tables via netstat2; Linux may fall back to bounded fixed `/proc/net` tables if the standard diagnostic interface is unavailable. No capture, redirection or router/DNS changes. UDP remote is unknown. Optional local DNS-observation JSON gives candidate domains with a 5-minute freshness window; competing names are ambiguous. A DNS observation is not a visited website and a sample timestamp is not connection start. No hidden capture or persistence; leaving the page pauses sampling.

```powershell
cargo run -- sql-review --source examples/sql_review.py
cargo run -- references --metadata examples/exploit_refs_metadata.csv --cves CVE-2026-1234,CVE-2026-5678
.\desktop\target\release\auditglass-sqlcheck.exe --i-own-target --url http://127.0.0.1:8080/search --parameter name
.\desktop\target\release\auditglass-connections.exe --i-own-host
```

Actual controlled acceptance:

```sh
python tasks/sql_lab_acceptance.py --output sql-receipt.json --checker desktop/target/release/auditglass-sqlcheck
python tasks/network_acceptance.py desktop/target/release/auditglass-connections network-receipt.json
```

The SQL harness creates a real ephemeral loopback HTTP service with a read-only in-memory SQLite fixture. Only the finite benign names are admitted to SQL. It independently checks row counts and then invokes the compiled Rust checker against each endpoint; no external traffic. The socket harness creates its own local TCP and UDP endpoints and two synthetic DNS names sharing one IP, then checks the exact endpoint/time/ambiguity contract while retaining no unrelated host connection rows.

## Chrome companion (unpacked MV3)

From Chrome's Extensions page enable Developer mode, choose Load unpacked and select the repository's `extension` directory (or unzip the CI extension artifact first). Open the popup on your authorized active HTTP(S) tab and explicitly analyze; export JSON and import it as Browser inventory in AuditGlass. The popup uses only activeTab and scripting. It never requests cookies/history/host permissions, and unknown cookie observations are explicit `null`. Counts describe top-frame direct DOM references only, not loads, CSS, srcset or nested frames.

Open Chrome DevTools (F12) and choose **AuditGlass** for the separate bounded Network Studio panel. Explicitly Start/Stop completed-response observations, filter the last 32 records, select an entry and edit the allowlisted response-header preview, then export a versioned coverage-aware JSON artifact. CSP, cookie and other sensitive values are intentionally omitted; the offline analyzer explicitly leaves those controls unassessed. Limited or edited evidence does not assert header absence. No URL/body capture, request replay, response mutation or automatic collection. No Native Messaging registration is implemented yet; transport is an explicit local export/import.

## Real local acceptance

`python tasks/live_acceptance.py desktop/target/release/auditglass-webcheck desktop/target/live-acceptance.json` runs an actual ephemeral HTTP server on loopback with weak/hardened responses, a controlled redirect, delay and synthetic secret. When OpenSSL is available it also creates an ephemeral untrusted HTTPS certificate and verifies rejection. No external targets are contacted; the known lab result is 4 HTTP requests, no unauthorized extra request. Desktop CI also launches the compiled GUI using a synthetic demo on native Windows and Linux.

## Implemented

- A pure, reusable library and thin CLI; deterministic versioned report schema.
- HTTP response security-configuration review: CSP, HSTS, content sniffing, framing, referrer policy and aggregate cookie flag observations. Give exactly one complete header block ending with a blank line, or the coverage-aware DevTools JSON projection; not a body, a HAR, or a redirect sequence. Cookie names and values are not copied into results.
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

- Case snapshots can already be saved and compared ([Case Evidence](#case-evidence-v07)). Managed history and retained source attachments with explicit consent remain planned.
- Local CycloneDX, Trivy, SARIF and ZAP imports are available ([External Reports](#external-reports-v06)). Signature-verified provider imports and independent provenance/freshness checks remain planned.
- Optional bounded read-only enrichment against explicitly configured services, with operator review before any data leaves the machine.
- Policy-as-data diagnostics, reproducible regression benchmarks, signed release artifacts, software bill of materials, and independently reviewed safeguards.
- No arbitrary command or MCP execution, payload deployment, remote control, credential capture, exploitation automation, privilege escalation, or stealth/evasion. Future acquisition is bounded and explicitly authorized.

For architecture and source inspiration, see [design decisions](docs/ARCHITECTURE.md). For defensive header guidance, see the [OWASP Secure Headers Project](https://owasp.org/projects/secure-headers-project) and [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html). The implemented checks are intentionally limited heuristics, not an OWASP conformance claim.

## Deterministic Audit Plan and MCP (v0.5)

Open **Audit Plan** in the desktop workspace, choose Web, Code, Inventory
or Full, select the local evidence files, and run. The same Rust engine is
available on the command line:

```text
auditglass plan --case example --profile web --headers examples/headers.txt
auditglass plan --case example --profile code --source examples/sql_review.py
auditglass mcp
```

The plan reports completed, missing, failed, excluded and cancelled checks
independently. A completed step with zero observations does not prove a site
is safe; missing evidence is never counted as clean. The SHA-256 per step
identifies the sanitized result, not the original artifact or its authenticity.
Plans are offline; the separate Live Web Check remains explicit and manual.

MCP runs over local newline-delimited stdio and supports the 2025-11-25 and
2025-06-18 handshake revisions. Six closed tools provide the rule catalog,
header analysis, browser inventory analysis, advisory matching, Python SQL
source review and indicator counts. They take bounded text, never paths or
commands, and return sanitized structured evidence. There is no network
access or remote MCP endpoint; the calling client controls the supplied data.

## External Reports (v0.6)

Select **External Reports** to load normalized metadata from an existing
local report produced during your authorized review. Supported formats:
CycloneDX JSON 1.5/1.6, Trivy JSON schema 2, SARIF 2.1.0, ZAP Traditional JSON.
There is no need to install or run the producers inside AuditGlass.

```text
auditglass import --format cyclonedx --report sbom.json --output summary.json
auditglass import --format sarif --report findings.sarif
auditglass import --format trivy --report review.json
auditglass import --format zap --report zap-report.json
```

The output contains source record counts, source-reported severity categories,
explicit canonical CVE IDs where supported, component records, and count of
supplied result sections. A report without results is not evidence that
anything was checked. Counts from different formats cannot be added as unique
vulnerabilities. No raw target URLs, filenames, original messages, secrets,
payloads, request/response data or exploit code are exported. Import is
bounded to 16 MiB and 500,000 JSON nodes; duplicate object keys are rejected.
AuditGlass does not execute these external scanners or validate their findings.

## Case Evidence (v0.7)

Use the desktop **Case Evidence** page to explicitly combine the exported
Audit Plan and normalized External Reports for the same case into a new
portable JSON snapshot. Keep separate dated snapshots (no automatic file
writing or hidden history); compare them later.

```text
auditglass case-build --case review --plan plan.json --trivy trivy-summary.json --output before.json
auditglass case-build --case review --plan updated-plan.json --trivy updated-summary.json --output after.json
auditglass case-compare --before before.json --after after.json
```

At case build, completed plan steps are checked against the SHA-256 of their
admitted result JSON. Only step statuses, counts and supplied result digests
are retained; the original evidence is not included. External sources retain
only normalized counts and canonical CVE labels. The case itself is not a
digital signature or attestation, and reopening it cannot reverify original
evidence that is no longer included. A missing result or changed profile
cannot imply that a finding was fixed. No source scanning or external network
requests are performed by the case tools.

### Windows renderer compatibility (desktop 0.7.1)

The default Windows build uses egui's WGPU renderer with the native
Direct3D 12 backend rather than requiring an OpenGL 2.0+ driver. This
addresses the observed Windows CI failure on the earlier Glow-only
build. A compatible Direct3D 12 adapter is required (hardware or available
software adapter). Linux retains the existing Glow renderer. The CLI
and evidence engine remain 0.7.0 and are unchanged by this desktop-only fix.

## Configuration Review (v0.8)

Use **Configuration Review** in the desktop workspace or the CLI to
inspect a specifically selected local file. No containers, package
managers, builds, Kubernetes services, or external network requests are
started by the review.

```text
auditglass config-review --format dockerfile --input Dockerfile
auditglass config-review --format kubernetes --input manifest.json
auditglass config-review --format npm-lock --input package-lock.json
auditglass config-review --format cargo-metadata --input cargo-metadata.json
```

The Cargo input is an existing JSON export from Cargo metadata format
version 1; npm supports lockfile versions 2/3. Kubernetes accepts supported
workload objects in JSON or an explicit List. Dockerfile checks selected
instructions without executing them. Each observation contains a stable
rule ID, source-reported control severity, static description and one-based
location (instruction line, manifest object, canonical package-lock entry,
or Cargo package array index). Missing or unsupported evidence is counted
as unknown, not as passing. No raw names, secrets, URLs or commands are
exported. The tool does not determine actual exploitability or replace
advisory matching. Input is bounded to 4 MiB; review limits reject excessive
records instead of silently truncating results.

## Evidence coverage and training-app validation (v0.9)

The Chrome panel now exports `auditglass-filtered-headers.json` instead of a
filtered plaintext block. It records source status, bounded normalized fields,
and whether fields were limited or the preview was edited. Import with
`auditglass audit --case CASE --headers auditglass-filtered-headers.json` or
the Web Audit Plan. CSP, framing and cookie values are never collected.
The core reports explicitly unassessed controls and does not infer a missing
security control from omitted data. Edited/limited projections are not treated
as complete observations. Raw header-only capture remains supported; do not
treat old DevTools filtered plaintext exports as full captures.

Comparison marks a one-sided observation **not comparable** when the other
snapshot explicitly lacked the relevant coverage. Invalid media types
also cause document-specific coverage to be unknown, rather than a false
clean result. An absent observation does not establish remediation.

The official DVWA Dockerfile at commit
`5c41a21910ff71d9aabfa356193c2fb9af035661` exposed a parser compatibility gap:
a final escaped line continuation. Handling now matches the documented
BuildKit parser behavior at that boundary, without executing a build or
asserting runtime configuration.

See [local training-application validation](docs/LAB_VALIDATION.md) for the actual Juice Shop, WebGoat and DVWA evidence checks and corrected coverage counterexamples.

## Lab Verification (v0.10)

The desktop **Lab Verification** workspace and the packaged
`auditglass-labcheck` binary run bounded deterministic diagnostic regression
checks against explicitly selected endpoints of a local test fixture.
They are **not** broad target discovery, automatically generated requests,
or an exploit engine.

Create a local manifest with at most four identified, unique numeric-loopback
probe endpoints and the exact expected diagnostic rule set for each. The
endpoint is constructed as HTTP `127.0.0.1` from the supplied local port and
simple path; no URL, external host, credentials, query, redirects, request
body, retry or path discovery is admitted. Example for an owned test fixture:

```json
{
  "schema": 1,
  "case_id": "LOCAL_LAB",
  "probes": [
    {
      "id": "header-regression",
      "port": 39080,
      "path": "/",
      "expected_status": 200,
      "expected_rules": ["hsts.absent", "mime.nosniff", "doc.type-unknown"]
    }
  ]
}
```

Choose the rules expected for **your** fixture. After starting your own
fixture on the specified local port, run:

```text
auditglass-labcheck --i-own-target --manifest lab.json --output lab-result.json
```

The same typed executor is available in the GUI only after a manifest is
loaded and the operator confirms the displayed local endpoints. Each
probe sends at most one HEAD request using the existing bounded response
header client (ten-second request timeout). Cancellation waits for the
current step to return and marks unstarted checks as cancelled. The
normalized report contains only opaque probe labels, rule IDs,
response status, timing, expectation match and explicit coverage state;
the local paths and raw response headers are not exported. A matched
diagnostic expectation is not evidence that the site is safe; incomplete
header coverage is a separate outcome, not a passing grade. CLI exit 0
means all diagnostic checks matched without a known incomplete marker,
1 means mismatch/partial/error or output failure, 2 means invalid input
or missing authorization.

## Source Review (v0.11)

The native Source Review screen, CLI, and additional MCP tools use
Tree-sitter syntax trees for explicitly supplied Python, JavaScript,
TypeScript, TSX, Java and PHP source. Select the language; the PHP input
must contain an opening PHP tag. No code is executed, imported,
resolved, compiled or sent anywhere by the analyzer.

```text
auditglass source-review --language javascript --source app.js
auditglass source-review --language typescript --source app.ts
auditglass source-review --language java --source Service.java
auditglass source-review --language php --source app.php
```

The analyzer identifies selected SQL-style call sites and classifies
direct literal arguments, inline assembly/interpolation, apparent separate
binding arguments (where the syntactic contract is recognized), or unresolved
expressions. It cannot infer receiver type, runtime data flow, actual SQL
semantics, driver binding, vulnerability or exploitability. Complete
syntax parsing is not complete data-flow or security coverage. Syntax
errors/limits reject the partial analysis. Reports contain only static
descriptions and 1-based line and UTF-8 byte column, not source strings.

The original `sql-review` Python command remains compatible. MCP now
exposes five additional read-only language-specific source review tools,
using the same core with a smaller 256 KiB text limit and bounded output.
No MCP tool opens a filename, runs a command or contacts a target.

**Java local-origin evidence (v0.16.1):** a query identifier in a directly
evaluated JDBC-style candidate call can now be associated with an immediately
preceding single local `String` initializer in the same block. A literal
initializer is reported as a literal source witness; an assembly initializer
remains unresolved with a more specific remediation prompt. Assignments,
nested calls, control-flow boundaries, multiple declarators, qualified
evaluation targets and ambiguous expressions outside the narrow rule remain
unresolved. No query values are exported and no receiver, driver binding,
taint flow or runtime behavior is proved. The observation schema and severity
contract remain unchanged.

**Independent quality baseline:** all 504 OWASP Benchmark Java SQL cases
were parsed. Candidate presence did not distinguish positive and negative
reference cases (63.97% vs 64.66%); no vulnerability or pentest success is
claimed. See [the measured baseline](docs/LAB_VALIDATION.md#016--independent-java-source-review-quality-baseline).

## Site Inventory (v0.12)

The native **Site Inventory** workspace and the packaged
`auditglass-crawl` executable map ordinary HTML navigation on a development
server you own at numeric loopback:

```sh
auditglass-crawl --i-own-target --port 8080 --path / --pages 16 --depth 3
```

The report lists visited paths, response status/coverage, distinct same-origin
links and discovered-but-not-fetched paths, in breadth-first order. HTML is
parsed with a standards-based HTML5 parser; JavaScript and comments are not
treated as navigation markup. The crawler makes one sequential GET per
admitted path; it does not follow redirects, query-bearing URLs, credentialed
URLs, external origins, or submit forms. It never saves response bodies.
Cancellation and partial coverage are explicit. Only an owned development
site should be used: GET may have side effects on a badly designed server.

Current coverage is static UTF-8 HTML links, not authenticated browser sessions,
SPA runtime routing, API enumeration, server-side hidden routes or a
vulnerability assessment. Non-HTML, failed transport, oversized body, unsupported
base URL, link limits and exhausted page/depth/time budgets remain visible.

## Offline Site Map (v0.13)

Pair HTML exports you selected with explicit route labels in the native
**Offline Site Map** workspace, or the packaged CLI:

```sh
auditglass-site-map --origin https://example.invalid --entry / \
  --page / index.html --page /about about.html \
  --page '/app#/settings' exported-settings.html
```

The supplied origin is only a URL resolution context, never contacted. Reports
record directed navigation edges, inbound counts, routes reached from the
chosen entry, unlinked exports, and links whose HTML exports have not been
supplied. Simple SPA hash routes are distinguished offline; script contents,
ordinary in-page anchors, login sessions, query values, markup and local file
paths are not exported. A missing export is not a broken live URL. Unreadable
exports and partial link extraction are separate states. Output order is stable
regardless of input order. The CLI writes JSON to stdout; the GUI has explicit
JSON export. No new dependency or network capability is added to the offline
graph.

## Application Evidence bundle (v0.14)

Combine explicitly selected normalized source-review, configuration-review and
offline site-map JSON reports into a case without rerunning the underlying
analyzers. The native **Application Evidence** workspace and core CLI accept
multiple components of the same format as distinct stable slots.

```sh
auditglass bundle-build --case APP --map map.json \
  --slot backend source '/app#/settings' source.json \
  --slot server-config config - docker.json \
  --slot frontend-config config - npm.json --output before.json
auditglass bundle-compare --before before.json --after after.json
```

A route association is operator-supplied; use `-` for application-wide evidence.
The bundle retains normalized counts, coverage and SHA-256 digests of canonical
result JSON, not source text, configuration values or selected local file
paths. Same-case comparison is by stable slot ID, kind, format and route.
Removed slots and changed formats/associations are not remediation evidence.
A digest binds normalized result bytes only, not input identity, authenticity,
actual runtime data flow or exploitability. Older Case Evidence v1 archives
keep their existing schema.

## Repeat Review (v0.15)

Analyze explicit raw source/configuration files once and reuse complete
normalized results from an explicitly selected previous run if the case,
slot ID, kind, format, route association, analyzer version, compiled analyzer source/lock fingerprint and exact byte
fingerprint match. No filesystem discovery, background watch or hidden cache.

```sh
auditglass review-run --case APP \
  --input backend source python - backend.py \
  --input image config dockerfile - Dockerfile --output run1.json
auditglass review-run --case APP --reuse run1.json \
  --input backend source python - backend.py \
  --input image config dockerfile - Dockerfile --output run2.json
auditglass review-bundle --run run2.json --output application-evidence.json
```

An optional `--map FILE` permits explicit route associations. SHA-256 of
raw admitted input bytes is retained in the local run JSON (no source text or
local paths). It is an equality key, not encryption or evidence authenticity;
use a trusted previous run. A changed engine version forces a new analysis.
Unreadable or rejected files are reported without stale success. A partial
run cannot silently export a successful-looking bundle. On CLI, a run with
failed slots still emits its report and exits nonzero. The application bundle
continues to contain only normalized results, without raw input fingerprints.

## Dependency Audit (v0.17: npm + Cargo)

**Windows:** download the `auditglass-desktop-windows-x64` artifact from
the latest successful [GitHub Actions run](https://github.com/triple6xseven/auditglass/actions),
extract it and launch `auditglass-desktop.exe`. The app opens the Start Here
guide. The Python scripts in `tasks/` are developer acceptance tests, not
required for use. A Python source picker is only for reviewing an existing
Python project file; it never runs the file.

For npm projects:

1. Locate your app's existing `package-lock.json` (lockfile v2 or v3).
2. Download the public [OSV npm advisory database ZIP](https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip).
3. Open **Dependency Audit**, select the lockfile and database ZIP (or a local
   OSV JSON file / extracted advisory directory), then run the audit.
4. Review package/version matches and advisory IDs; use the published fix
   endpoints as remediation leads, validate updates in your own project, and
   rerun the same audit. Save JSON if needed.

Core CLI:
```sh
auditglass sca --case APP --lock package-lock.json --osv all.zip --output dependency-audit.json
auditglass sca --case RUST --ecosystem cargo --lock Cargo.lock --osv crates-io-all.zip --output cargo-audit.json
```

The [OSV format specification](https://ossf.github.io/osv-schema/) defines
introduced, fixed, last-affected and limit events. Exact versions and supported
SEMVER events are matched against locked versions according to precedence.
Unsupported metadata, invalid records, duplicate advisory IDs and unrecognized
lock entries are explicitly counted. Duplicate identical package versions are
grouped by occurrence. Withdrawn records are skipped. A known advisory match
is a dependency remediation lead, not proof of installation, exploitability,
runtime reachability or complete coverage. Fix endpoints do not assure that
an upgrade resolves every advisory. No source code or package execution,
network requests, or automatic modifications occur during the audit.


### Rust / Cargo dependency audit (v0.17)

Select **Cargo · Rust** in Dependency Audit or explicitly pass
`--ecosystem cargo`. Supply a local Cargo.lock v3/v4 and the matching
[public crates.io OSV archive](https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip)
(the app never downloads it automatically). Legacy npm CLI and JSON schema
1 stay unchanged; the Cargo result uses schema 2 with explicit ecosystem,
selected-ecosystem coverage, and `dev_only: null` because Cargo.lock does
not determine dependency kind. RustSec's allowlisted informational category
(unmaintained/unsound/notice) is retained if explicitly supplied and
consistent across matching affected entries. Unclassified matches are
not called confirmed vulnerabilities.

Registry origin, installed checksum, features and reachability are not
verified. Only the canonical declared crates.io index sources are admitted;
Git, local/workspace, alternative registry, ambiguous identities and
malformed records count as unknown. OSV uses crate-name normalization and
SemVer identity/ranges; other ecosystem/Git evidence is not silently
converted. No package is downloaded or executed by this audit. Result
size and evaluation work are bounded, and withdrawn duplicates are
excluded. See [the real lockfile validation](docs/LAB_VALIDATION.md#017--cargo-lockfile-advisory-validation).


### Paired dependency retest (v0.18)

Run the same admitted OSV data against two local lockfiles:
```sh
auditglass sca-retest --case APP --before before-lock.json --after after-lock.json --osv osv-npm.zip --output retest.json
auditglass sca-retest --case RUST --ecosystem cargo --before before-Cargo.lock --after after-Cargo.lock --osv osv-crates-io.zip
```

The independent report includes both legacy audit results, observed match counts,
the exact SHA-256 of each consumed lockfile, selected-ecosystem advisory count,
and an admitted JSON stream digest. That digest is SHA-256 of ASCII
`auditglass-osv-admitted-json-v1` followed by NUL, then each admitted JSON
text's unsigned 64-bit big-endian byte length and exact UTF-8 bytes in visit
order. It is not the archive checksum. Both bounded passes must produce the
same digest and database counts; otherwise no retest is emitted. Identical
counts or filenames alone cannot establish equal input. The report retains
unknown lock records and unsupported checks separately for both sides;
positive selected-ecosystem data only establishes that at least one active
record exists, not complete coverage. Disappeared rows are not proof of
remediation. The ordinary `sca` JSON remains unchanged; ordinary scans
do not compute these receipts.
