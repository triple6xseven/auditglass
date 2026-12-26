# Architecture decisions: a local evidence workbench

**Status:** v0.3 design and implementation scope, with a separate proposed next phase. This is not a claim of feature parity with other security products or of completed release verification.

AuditGlass is an operator-controlled, local-first defensive analysis workbench for Windows and Linux. It brings together reviewable evidence, typed observations, comparison, and reporting without becoming an autonomous acquisition or exploitation platform. The operator supplies authorized evidence or selects one explicitly authorized endpoint for a manual header check; the application does not discover targets, control machines, transmit edited messages, or prove that a service is exploitable.

## ADR 01 — One analysis engine, three narrow entry points

**Accepted.** Keep Rust as the engine and build thin presentation adapters. The v0.3 source scope is:

```text
 CLI (local files)          Desktop (local files / offline text lab)
          |                              |
          |                   bounded explicit worker lanes
          +------------------------------+
                         |
               typed artifact admission
                         |
     headers / browser / IOC / advisories / local lab
                         |
          sanitized findings and typed observations
                         |
         v1 report / comparison / integrity receipt
                         |
                        UI or explicit local export

 Chrome popup (explicit activeTab)     DevTools (explicit metadata panel)
                  |                              |
                  +-------- local JSON / headers --------+
                                      |
                         operator-selected import
```

- **Engine:** the Rust library controls artifact shape, limits, deterministic diagnostics, normalized indicators, report comparison, and SHA-256 receipts. Use serde for versioned schemas rather than hand-parsing JSON. Front ends do not reimplement rules. Receipt verification means equality to an independently trusted digest, not a signature or factual verification.
- **File boundary:** use the shared local artifact helpers to enforce size, UTF-8, regular-file admission, and exclusive new-file export. Path checks are not a filesystem sandbox or proof of local provenance; choose trusted directories. Report and raw-artifact budgets differ deliberately. Diagnostics do not echo user input or paths.
- **Desktop:** native eframe/egui, explicit typed jobs, one worker operation at a time; completion wakes the UI rather than polling every frame. Large result views render a bounded visible portion. The offline HTTP lab reviews user-supplied examples, compares revisions and applies explicit local encoding/decoding operations. It does not open a client connection, submit an edited example, or retain laboratory text as general case history.
- **Chrome MV3:** the popup requests analysis of the current HTTP(S) tab only after a click. It exports six aggregate inventory values, with cookie observation explicitly unknown. The DevTools metadata panel is explicit, bounded and separate from the popup; observations are metadata, not request/response payload capture. No browser history/profile extraction, page secrets, blanket host permission, automatic upload, or direct Native Messaging bridge. The local-file handoff is an intentional trust boundary.
- **Reporting:** keep observations separate from confidence and scope. A configuration finding is not proof of vulnerability or compromise. A missing observation after comparison is not proof of resolution; different source coverage may explain it. Export only approved structured fields.

## ADR 02 — Borrow the interaction patterns, not active capabilities

**Accepted.** The following primary sources were reviewed for design patterns on 2026-12-26. These are references, not embedded tools, copied implementations, compatibility claims, or endorsements.

| Reference | AuditGlass design decision |
| --- | --- |
| PortSwigger [Inspector](https://portswigger.net/burp/documentation/desktop/tools/inspector), [Comparer](https://portswigger.net/burp/documentation/desktop/tools/comparer), [HTTP history](https://portswigger.net/burp/documentation/desktop/tools/proxy/http-history) | Make local evidence navigable through grouped metadata and explicit before/after comparison. Add a searchable historical view only over admitted observations; keep laboratory revisions distinct from observed evidence. No interception, replay, or live message editing. |
| Wireshark [display filtering](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkDisplayFilterSection.html), [packet details pane](https://www.wireshark.org/docs/wsug_html_chunked/ChUsePacketDetailsPaneSection.html) | Separate stored evidence from its filtered projection. Present typed details and label derived fields, rather than representing calculations as original observations. |
| [Metasploit module base class](https://docs.metasploit.com/api/Msf/Module.html) | Adopt the architectural idea of a stable descriptor and common interface. AuditGlass modules are compiled, bounded offline analyzers with declared schemas, versions, budgets and outputs, not executable scripts or exploit modules. |
| [ZAP passive scanner](https://www.zaproxy.org/docs/desktop/addons/passive-scanner/) | Keep diagnostic rules free of side effects on the material they analyze. Apply rules to admitted local artifacts, without operating a proxy or requiring new traffic. |
| mitmproxy [Flow abstraction](https://github.com/mitmproxy/mitmproxy/blob/main/mitmproxy/flow.py) and [typed HTTP transaction model](https://docs.mitmproxy.org/stable/api/mitmproxy/http.html) | Model related request/response metadata as a typed observation, allowing missing parts and errors explicitly. Never infer a successful exchange from an incomplete sample. There is no live flow control or connection state. |
| [HackBar](https://github.com/0140454/hackbar) | A manually operated browser-adjacent workbench can reduce context switches. Keep local text transformation and observation review explicit; omit live execution, offensive snippets, automated probing and payload catalogs. |
| Shodan [indexed device metadata](https://help.shodan.io/the-basics/what-is-shodan), [data timeframes](https://help.shodan.io/mastery/data_timeline) | A searchable observation index needs independent source and freshness metadata. Unlike a global internet index, AuditGlass's proposed index is limited to evidence the operator knowingly imports for their own authorized assets. Imported external records are historical observations, not current reachability or verified vulnerabilities. |

### Visual attribution

The independently implemented Rust palette and browser CSS draw visual inspiration from two owner-controlled MIT projects at inspected commits:

- [ReflexCore, a810a8280c67c47e0523111b72269fea4da30ac8](https://github.com/triple6xseven/ReflexCore/tree/a810a8280c67c47e0523111b72269fea4da30ac8), Copyright (c) 2026 triple6xseven (https://github.com/triple6xseven) and ReflexCore contributors; [MIT license](https://github.com/triple6xseven/ReflexCore/blob/a810a8280c67c47e0523111b72269fea4da30ac8/LICENSE).
- [ZxcLagLab, ac772da3d440fb52c908eab48ca2e5a3f08506fe](https://github.com/triple6xseven/ZxcLagLab-Network-testing-tools---lag-simulation/tree/ac772da3d440fb52c908eab48ca2e5a3f08506fe), Copyright (c) 2026 Brooks; [MIT license](https://github.com/triple6xseven/ZxcLagLab-Network-testing-tools---lag-simulation/blob/ac772da3d440fb52c908eab48ca2e5a3f08506fe/LICENSE).

Only the palette concepts and visual hierarchy informed the new UI; neither reference's runtime, C#/network logic, nor third-party assets are incorporated.

## ADR 03 — Indexed evidence and provenance, not target discovery

**Partially implemented in v0.3.** A static rule registry now supplies known rule metadata and snapshot admission; the local asset inventory supports latest supplied observations, typed filters, counts and same-case comparison. It is not a historical evidence store or proof a service is currently accessible. Remaining work below is a deliberately constrained case index. Avoid a new generic agent runtime or an opaque scoring system. Build in this order:

1. **Capability registry.** Register built-in pure analyzers and local transforms with a stable identifier, parser/rule version, accepted artifact schema, memory/item limits, and output schema. Select them from a closed typed job set, not arbitrary commands, dynamic plugins, or AI-directed tool calls. The front ends may render descriptors but cannot invent capabilities.
2. **Asset and observation model.** An asset is an explicitly scoped local case record; its identity does not depend on live name resolution. Each immutable observation has an ID, asset/case reference, source kind, observed and imported times (unknown is valid), source-schema version, analyzer version, completeness and digest of the admitted representation. Separate observed facts, calculated diagnostics and user annotations. A digest binds bytes, not identity or authorization; no secrets or unredacted payloads enter index records.
3. **Local queries and timeline.** Keep the case's admitted observations unmodified. Build rebuildable indexes by asset ID, source kind, observation time, rule ID and severity. Display filters select rows for presentation only; they neither mutate evidence nor dispatch network operations. Show the total matching/available count and the coverage behind each comparison. Prefer typed local predicates and virtualized rows over scripting or repeatedly scanning/rendering the whole dataset.
4. **Additional offline input.** Support bounded, pre-sanitized metadata exports from authorized local PCAP analyses, not raw packet capture, payload reassembly, credential inspection or privileged network drivers. Use explicit typed fields (protocol class, length/count, source reference, time, coverage) and reject unsupported records. An optional provider-import adapter should admit only a user-supplied, scoped and redacted observation file, with provider and freshness separate from local evidence. No automatic external lookup, external crawling, global scanning or bulk target indexing. The separate v0.12 local-development inventory is described below.
5. **Explicit retention.** Start with a bounded in-memory case index and versioned exports; add durable case storage only after retention, deletion, consent, restart recovery, and duplicate-import semantics are verified. No hidden persistence or sync. The UI displays which evidence is present and what is missing.

### Proof gates for the next implementation

- Local CLI and desktop use the same validated synthetic input and produce equivalent structured results; unknown versions, duplicate records, rejected artifacts and cancellation admit no partial case.
- A filtered view changes visible rows only. The underlying observation IDs/digests and unfiltered counts stay unchanged; derived fields remain distinguishable from source values.
- Re-importing the same scoped source follows explicit deduplication semantics. An independently supplied newer observation and an older one both retain provenance; neither silently replaces the other.
- Fixed-seed, bounded fixtures cover sparse/dense histories, stable ordering, invalid shapes, resource ceilings and large views. Measure render work, parse time and peak allocations against the existing local front end. Report measured results, not assumed speedups.
- No autonomous network activity, traffic manipulation, credential or cookie collection, arbitrary command execution, exploit automation, C2, privilege escalation, or monitoring of third-party targets. These exclusions are structural boundaries, not runtime switches.

Any future change to acquisition or persistence requires a separate design decision, explicit scope, threat model and independent negative tests.


## ADR 04 — Narrow, explicit live response acquisition

**Implemented in desktop v0.3.** The live check is separated from the pure engine and desktop raw editor. The operator confirms the exact endpoint; one HEAD or GET is permitted, bounded by one request and timeouts, using normal TLS validation and no proxy, redirects, retries, cookie store, arbitrary headers or body analysis. Only HTTPS or explicit numeric loopback HTTP for the operator's laboratory is admitted. No query or fragment is accepted by this checker. The sanitized response-header subset feeds the same core rules. Cookie attribute flags are retained only through synthetic placeholders, never raw values. No payload, mutation, target discovery or automation follows.

Acceptance uses an actual ephemeral loopback HTTP service, weak/hardened header controls, 302 redirect and a delayed response, plus an untrusted HTTPS certificate when available. It measures actual response-header time, exact server-side request count and the absence of leaked synthetic raw values. This is a configuration check, not a penetration-test verdict.


## ADR 05 — Local source review and connection metadata (v0.4)

The Python SQL review uses a bounded syntax tree, not regex-matching comments or executing source. A candidate dynamic query is not proof of injection; unresolved expressions remain unknown. The real SQLite contract fixture uses only finite benign ordinary names, measures actual HTTP status and row counts, and confirms that separate binding preserves results. The Rust loopback SQL checker independently evaluates status differences without reading body content.

Exploit-DB is a CVE-associated exploit metadata archive, not an advisory or exploitability oracle. Our adapter correlates explicitly supplied CVEs with the operator's local CSV metadata, counts deduplicated matching records and retains supplied freshness/verification markers only. No code, link to exploit content, arbitrary file paths, titles, remote fetch, or execution. See [official metadata manual](https://www.exploit-db.com/searchsploit).

Network Monitor uses connection-table observations instead of ZxcLagLab's traffic-control design. Windows and Linux backends expose endpoints/state, not actual packet payload or page identity. Use sample time, never pretend it is connection start; UDP remote stays unknown, same-IP DNS evidence can be ambiguous, and no inferred page visits. Explicitly imported bounded DNS logs are a separate evidence class. No router changes or privileged capture.

## ADR 06 — Next: deterministic Audit Plan

Nikto's [configuration/selection model](https://github.com/sullo/nikto/wiki/Scan-Tuning) and [reporting](https://www.cirt.net/nikto2-docs/reports.html) inspire profiles, closed typed skill selection, scope, coverage, and reports. The [official repository license](https://github.com/sullo/nikto/blob/main/README.md) restricts reuse of its rule databases; AuditGlass does not copy Nikto code or databases. Keep original tests and typed artifact contracts. A future planner should only select pre-registered checks and explicitly admitted evidence/scope, execute bounded deterministic jobs, record per-check evidence and unknowns, and never invoke arbitrary commands or automatically exploit targets.

### v0.5 implementation and comparison with Kali's ecosystem

The [Kali metapackage documentation](https://www.kali.org/docs/general-use/metapackages/)
distinguishes the default desktop set from `kali-linux-everything` (the
complete metapackage catalog). AuditGlass does not install all of these
packages: distribution packaging is not a portable API. Our Windows/Linux
engine admits typed evidence, not process names, and never invokes an arbitrary
external CLI. Separate open-source projects inform interoperable formats:

- [Nikto](https://www.kali.org/tools/nikto/) — profile and rule coverage model;
  the implementation uses original rules, not its GPL/database content.
- [OWASP ZAP passive rules](https://www.zaproxy.org/docs/desktop/addons/passive-scan-rules/)
  — configuration evidence categories; future adapter for operator-supplied,
  pre-sanitized report metadata, not automatic active scanning.
- [Trivy](https://www.kali.org/tools/trivy/) — dependency/SBOM and configuration
  observations; future typed SBOM/report admission (not yet implemented).
- [Wireshark](https://www.kali.org/tools/wireshark/) — structured protocol
  observations; current own-host socket metadata and explicit DNS import differ
  from packet dissection. Future sanitized export interoperability is separate.
- [MCP 2025-11-25 tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
  — deterministic local skills exposed to clients via explicit text schemas
  and structured results. The newer stateless protocol is not implemented.

The v0.5 plan composes seven pure core skills with stable ordering and
four profiles, with explicit missing/failed/excluded/cancelled states.
GUI and CLI call the same typed file adapter; excluded files are not read.
The MCP adapter has separate, smaller bounds and exposes six individually
callable read-only tools. Future imported findings must preserve confidence,
scope and provenance, and distinguish candidate observations from confirmed
defects. Passing a plan is not a security certification.

## ADR 07 — External report adapters (v0.6)

Keep the third-party producer outside the workbench, use its documented JSON
interchange format, and admit only local explicitly selected evidence.
The shared strict JSON boundary rejects duplicate fields, trailing data,
excessive structure and oversized input. Format-specific code owns source
shape validation and bounded records; the aggregate report checks its own
severity count invariant. Source-reported severity is distinct from locally
verified configuration findings. CVE IDs are extracted only from explicit
supported fields and exact canonical shapes; no raw messages or URLs are
exported. Empty result arrays and missing sections are distinguishable, but
neither can certify the application.

References: [CycloneDX specifications](https://cyclonedx.org/specification/overview/),
[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html),
[Trivy reporting](https://trivy.dev/docs/latest/guide/configuration/reporting/),
[ZAP Traditional JSON](https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/).
The desktop retains the latest normalized summary per format only in its
session. No merging of counts into invented distinct vulnerabilities; no
embedded scanner binaries, privileged access, auto-fetch, or command execution.

## ADR 08 — Portable case snapshots

Case-build consumes explicitly selected exports from existing typed analyzers.
Inputs must satisfy the strict JSON boundary and respective versioned schema.
At build time, the plan's result digest and status/count/coverage relationships
are checked. Only normalized step/status/count/digest and external summaries
survive. Case ID is an operator label, not evidence that different producers
reviewed the same target. Do not retain source paths, raw evidence, timestamp
claims or arbitrary producer fields.

Case snapshots are deterministic, session-oriented and create-new only.
Comparison requires identical case IDs. It shows directional differences
and explicit incomplete/incomparable coverage rather than counting a missing
observation as repaired. Even a supplied CVE absent from later evidence is
only not observed in the later source, not a proof of remediation.

## ADR 09 — Deterministic local configuration and dependency checks

This layer consumes explicitly selected configuration/metadata, never
executes a Dockerfile, package installation, Cargo build, Kubernetes API
request, or remote lookup. Four format adapters share a bounded input
boundary, stable ordering, static messages and format-specific one-based
source locations. The source schema and explicit controls drive observations;
unresolved, omitted, inherited or unsupported controls remain unknown.
The result is a local review, not a vulnerability verdict or a proof of
runtime behavior. Existing CVE metadata and source review remain separate.

Primary references: [Dockerfile reference](https://docs.docker.com/reference/dockerfile/),
[Kubernetes security context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/),
[npm lockfile format](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json),
[Cargo metadata format](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html).

## ADR 10 — Coverage is part of evidence, not absence

A filtered DevTools plaintext export is not a full response capture.
Comparing an identical complete synthetic response with its former filtered
export yielded two unsupported absence observations (CSP/framing). Keep the
five existing allowed fields and privacy boundary, but serialize a strict
versioned JSON projection and explicit limited/edited flags. Preserve this
metadata through header analysis: uncollected CSP, framing and cookie fields
always emit an informational coverage marker, and limited/edited input
cannot support absence assertions. Unknown header coverage participates in
snapshot comparison as not-comparable changes rather than invented remediation.
Legacy full raw headers are accepted as operator-supplied full evidence; old
filtered plaintext lacks the missing coverage metadata and cannot be upgraded
automatically. Invalid Content-Type syntax is explicit unknown coverage.

External sandbox lessons require application state, code semantics and
authorization context beyond current analyzers. Locally obtained response
headers and static deployment/package metadata are valid observations, not
evidence of challenge completion or exploitability. Training app validation
reports must distinguish explicit source controls, coverage and unknowns.

## ADR 11 — Bounded lab verification state machine

Separate manifest admission, observation acquisition, and outcome evaluation.
The Rust core contains no network operations. It admits a versioned strict
manifest of at most four unique explicitly selected numeric-loopback
endpoints, with an expected final HTTP status and exact set of known
header diagnostic rule IDs. The packaged desktop/CLI executor runs the
existing one-request HEAD transport only after explicit authorization,
with cancellation at step boundaries and no retries, discovery, payloads,
authentication or redirects. The manifest cannot express an arbitrary
host, tool, command, credential or request body.

Result states are matched diagnostic expectation, mismatched expectation,
partial coverage, observation error and cancelled. Reconstruct the
published normalized report from the admitted manifest and known observed
rule IDs; inconsistent derived fields are rejected, and raw URLs,
paths, server text and credential values are not exported. A matched
diagnostic set is not proof of application security. This architecture is
a repeatable local QA/regression engine, not a general attack planner.

## ADR 12 — Polyglot local candidate source review

The observed training stacks include JavaScript/TypeScript (Juice Shop),
Java (WebGoat), and PHP (DVWA). Extend the existing Python syntax-review
contract with language-specific Tree-sitter grammars and one shared
bounded parser/traversal. The closed adapters classify candidate SQL-style
call syntax only: literal, inline construction, apparent binding where
appropriate, and unresolved expressions. They do not execute or import
source, traverse directories, infer runtime types or taint paths, or
assert SQL injection. Invalid/incomplete parsing and traversals fail closed,
and only static descriptions/positions leave the analyzer. The same
pure core serves the local CLI, desktop and closed MCP adapters.

Grammar sources: [JavaScript](https://github.com/tree-sitter/tree-sitter-javascript),
[TypeScript/TSX](https://github.com/tree-sitter/tree-sitter-typescript),
[Java](https://github.com/tree-sitter/tree-sitter-java),
[PHP](https://github.com/tree-sitter/tree-sitter-php). All are pinned in
dependency lockfiles; existing Python path remains compatible.

Raw lexical-density admission in the new source-review path counts
word runs, punctuation and newlines even inside comments or strings;
it rejects inputs over 250,000 units before AST allocation. A separate
parser callback cap bounds typical parser work. These are conservative
resource proxies, not guarantees of a hard memory ceiling. Dense/minified
valid source may require review in smaller source units; rejection is
never an empty/clean report. The legacy direct Python sql-review command
retains its previous admission and parser behavior.


## ADR — Site Inventory (v0.12)

The desktop adapter is separate from the offline analysis crate. One
operator-selected numeric loopback port and simple path define the site.
A breadth-first queue and hash set admit each same-origin path once. A single
ureq agent, HTML5 parser and compiled link selectors are reused for the
invocation; page bodies are discarded after parsing. The GUI uses a worker
thread, cancellation at page boundaries and explicit export. Neither the core
CLI nor the MCP tool registry acquires a network traversal entry point.

The CLI reports visited paths, response status/type, link extraction coverage,
unvisited discovered paths and termination state. Same-origin HTML base
resolution is supported in the same path subset. Foreign base URLs,
non-HTML, unsuccessful HTTP status, unavailable/oversized bodies, and
incomplete traversal are explicit. No script execution, credential handling,
API discovery, form submission, redirects or query exploration. A
local development server can return side effects to GET, so the operator
must own the instance and use a test dataset. The packaged acceptance runs
against an actual local HTTP fixture and verifies both request history and
reported coverage.

## ADR — Offline Site Map (v0.13)

Extract HTML navigation through a shared pure parser used by the local live
inventory and explicitly selected HTML exports. Only the offline mode retains
simple hash routes and nofollow links as graph edges; the live traversal keeps
its existing admitted path semantics. The offline origin is a resolution
context, not a network destination. A directed route graph uses an indexed
adjacency list and breadth-first reachability from the selected entry, retaining
unknown/unavailable exports separately from observed links. The graph does not
infer runtime routes or authenticate to a website. Case-local coverage can
later correlate with separately imported source observations without recrawling.

## ADR — Application Evidence bundle (v0.14)

The portable core adds a distinct versioned bundle to combine already
normalized source, configuration and offline map reports without reanalysis.
Each artifact is explicitly associated with one case-local slot identifier;
multiple reports of the same format remain separate. The optional site map
is validated against the original graph invariants at admission and retained
as route/coverage summaries and a digest. A route assignment is an operator
annotation only, not runtime causality. Same-case before/after comparison
distinguishes removed, added, changed, unchanged and non-comparable slots.
No combined vulnerability count or attack verdict is derived. The prior
Case Evidence format and the offline/network split remain unchanged.

Result digests are computed by streaming compact key-ordered parsed JSON
directly into SHA-256. Original file whitespace is not the digest identity;
array order, locations and display text can affect it even though those are
not retained in the summary. A summary-only bundle cannot recompute or
authenticate the original result digest without its input. In the source
summary, unknown is the subset of unresolved-query candidates, not a count
of unexamined runtime calls. It does not imply full coverage when zero.

## ADR — Explicit incremental review (v0.15)

Review runs add an operator-selected reusable cache keyed by full input bytes,
case and slot identity, format, route, exact engine release version and compile-time hash of relevant analyzer sources and dependency locks. Same-version analyzer changes invalidate reuse.
The input is read once per invocation; cache hits do not invoke the grammar
or configuration analyzer. Result summaries and normalized result hashes
use the same bundle admission functions. Raw input fingerprints stay in the
local run artifact; an exported bundle omits them. Cached reports are
untrusted local evidence, structurally validated but not independently
re-executed or authenticated. Failed slots cannot be silently omitted from
the successful bundle conversion. No background cache, discovery, network,
credential or execution capability is introduced.


## ADR — Bounded Java local-origin hints (v0.16.1)

The Java syntax adapter may examine only an immediately preceding single
String declaration in the same straight-line block when the query argument
is a simple identifier and the call is directly evaluated. The analyzer
does not follow aliases, branches, assignments or interprocedural flow.
Literal initializers map to the existing informational literal-query kind;
local possible assembly is still unresolved, with a specific static message.
No new kind, severity, report schema, source storage or dependency is
required. Review-run engine identity changes alongside the analyzer.
The benchmark proxy retains its previous meaning; origin-description
counts are separate and do not imply vulnerability or coverage.


## ADR — Explicit Cargo SCA and bounded shared matcher (v0.17)

Do not add another independent detector framework. Keep the existing
offline OSV streaming loader, duplicate accounting and matching engine.
Explicit ecosystem selection isolates registry identities; Cargo.lock
v3/v4 is parsed by bounded TOML input with an ordinary recursion-limited
parser, not by executing the package manager. Preserve the npm schema 1
serialization. Cargo schema 2 adds ecosystem coverage, nullable dependency
kind and explicitly supplied RustSec informational classifications. Follow
[OSV crates.io spelling semantics](https://google.github.io/osv.dev/post-v1-query/)
and [Cargo's registry identity rules](https://doc.rust-lang.org/cargo/reference/registry-index.html);
ambiguous normalized lock identities remain unknown. Unknown formats/ranges
and conflicting classifications are not guessed.

The common evaluator charges range-event work as well as comparison
pairs and bounds projected result allocation (including aliases and fix
endpoints). No source URLs, checksums, raw advisory bodies, Git histories
or exploit content are returned. Withdrawn records without affected rows
are admitted for duplicate exclusion. The normalized match count is not
a distinct vulnerability count or proof of reachability.
