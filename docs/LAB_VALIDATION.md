# Local training-application validation (26 December 2026)

This is a bounded real-world **diagnostic coverage** check, not an
exploitation exercise, a vulnerability census, or an OWASP certification.
Training applications were started only on numeric loopback and shut down
after the checks. No external targets, accounts, authenticated lessons,
request payloads or challenge solutions were exercised. All counts below
are sanitized configuration observations, metadata counts, or explicit
unknown coverage; none establishes actual exploitability.

| Application / artifact | Actual evidence and AuditGlass 0.8 result | Coverage limitation |
|---|---|---|
| [OWASP Juice Shop v20.5.0](https://github.com/juice-shop/juice-shop/releases/tag/v20.5.0), Linux x64 official distribution, Node 24.24.0 | One HEAD and one GET on the local root both returned HTTP 200 and the same three header observations; official packaged CycloneDX inventory: 587 components, zero declared vulnerability records, zero result sections | A missing vulnerability section is not a clean scan. No lessons or application state tested. |
| Juice Shop official server/frontend npm lockfiles (tag commit `ab1f9935be5aaaaab0e9f9cfe5daf6f237764f23`) | Server 1,276 records, 1,180 unknown, 6 informational observation records; frontend 824 records, 699 unknown, 10 informational records about install scripts. Original Dockerfile: 28 instructions, two image-reference observations | An install script is not necessarily malicious. Coverage gaps are not a vulnerability result. Distinct scopes cannot be deduplicated as one finding set. |
| [OWASP WebGoat v2023.8](https://github.com/WebGoat/WebGoat/releases/tag/v2023.8), official JAR, Java 21.0.13.1 | One local HEAD to the unauthenticated login page: HTTP 200, 217 ms, five header observations. Official version-matched Dockerfile review: 11 instructions, one image pinning observation | No login or lessons; the offline Dockerfile is not the standalone runtime configuration. HSTS observations on local HTTP do not establish an HTTPS issue. |
| [DVWA upstream commit](https://github.com/digininja/DVWA/tree/5c41a21910ff71d9aabfa356193c2fb9af035661) | Original Dockerfile rejected by 0.8 on legal EOF continuation; corrected 0.9 accepts it unchanged: 10 inspected, one unknown, two observations | No PHP/database/container runtime available in the test environment. The upstream `impossible` default is a teaching control, not a proven running security configuration. |

Juice Shop, WebGoat and DVWA supply different application stacks and lesson
semantics. There is no single equivalent global maximum difficulty across
these applications. Current AuditGlass does not solve their assignments
or simulate authenticated application logic. The official training references
are the [OWASP Developer Guide: Juice Shop](https://devguide.owasp.org/en/07-training-education/01-vulnerable-apps/01-juice-shop/)
and [WebGoat](https://devguide.owasp.org/en/07-training-education/01-vulnerable-apps/02-webgoat/).

## Independent controls and fixes in 0.9

- A fresh local weak/hardened HTTP fixture produced eight versus zero
  observations in both live and offline checks. The independent check
  also confirmed a redirect was not followed and an untrusted TLS
  certificate was rejected before an HTTP request.
- An invalid concrete media type previously yielded zero observations;
  it now explicitly emits `doc.type-unknown` and skips HTML-specific
  claims.
- The previous DevTools filtered plaintext export could report omitted
  CSP/framing as absent. The same complete local response now yields
  zero full-header observations versus only the informational
  `header.projection-redacted` coverage marker in the new typed export.
  Limited or edited evidence adds a distinct marker, and comparisons
  distinguish non-comparable observations from absence.
- The real DVWA Dockerfile EOF continuation rejection was reproduced
  and corrected consistently with the [pinned BuildKit parser](https://github.com/moby/buildkit/blob/7cbc3e4490e7c2af6ec2d98ed549790687fa11fa/frontend/dockerfile/parser/parser.go#L351-L382).
  The original file is not bundled here; synthetic regression tests
  enforce the same boundary.

These checks do not claim that a hardened fixture is invulnerable.
Re-run the local acceptance tests and review the exact current input
coverage before drawing conclusions about any real system.

## 0.10 — deterministic lab verification

The new lab verification runner was independently exercised using the
packaged-shaped Linux debug binary. A controlled local fixture exposed two
explicit endpoints (weak and hardened response headers); the manifest expected
five and zero diagnostic rule observations respectively. Exactly two HEAD
requests were observed, both returned 200 and both matched. Invalid or
unauthorized input was independently verified to make zero connections.
A matching rule set means the diagnostic regression expectation matched,
not that the application is safe.

The same standalone WebGoat v2023.8 release was restarted on owned
127.0.0.1 listeners. One selected login-page HEAD returned HTTP 200 in
244 ms and matched all five previously recorded rule identifiers. The
normalized report has one matched check, zero mismatches/partial/errors/
cancelled, and contains no raw endpoint. Both local WebGoat listeners
were shut down. No account or lesson actions were performed.

The same official Juice Shop v20.5.0 distribution was restarted under
Node 24.24.0 with a verified numeric-loopback listener and the existing
local lab's outbound connection restrictions. A one-probe manifest
matched HTTP 200 in 8 ms and the exact three earlier diagnostic rule IDs.
The report contained no missing or unexpected rules and no partial,
error or cancelled check. The listener was shut down. These are repeatable
diagnostic checks, not passed Juice Shop challenges.

## 0.11 — local source-review witnesses and resource controls

The six selected grammars were independently exercised with exact positive
and negative syntax controls (40 candidate observations from six neutral
fixtures). Those fixtures were never executed. The same candidate syntax
can appear in unrelated APIs; receiver identity, driver semantics and
tainted data flow are not established by these checks.

Real-file witnesses, reviewed locally from explicitly selected source only:

- Our own `extension/panel.js` and `extension/collector.js`: both parse
  completed, neither contained a recognized SQL-style candidate call.
- Official [WebGoat v2023.8 bootstrap Java source](https://github.com/WebGoat/WebGoat/blob/5357a65e054976cd7d79b81ef3906ded050ed921/src/main/java/org/owasp/webgoat/server/StartWebGoat.java),
  2,387 bytes: parse completed, zero selected JDBC-style candidates.
- Official [DVWA common PHP helper](https://github.com/digininja/DVWA/blob/5c41a21910ff71d9aabfa356193c2fb9af035661/dvwa/includes/dvwaPage.inc.php),
  24,376 bytes: parse completed, two candidate observations (one inline
  construction, one unresolved expression). Neither is a confirmed flaw.

The independent resource witness used identical neutral data and Linux
debug CLI builds. Before density admission, a syntactically valid but
extremely dense 2 MiB file was rejected after tree allocation in roughly
3.20 s with peak RSS 357,992 KiB. After the new preflight, the same input
was explicitly rejected before parsing in 3.5 ms with peak RSS 11,392 KiB
(one run each, not a hardware-independent performance guarantee). A
neutral 2 MiB file still parsed fully: three-run median 48.1 to 53.8 ms,
peak RSS unchanged at 11,392 KiB; normalized output byte-identical.
This is a deliberate resource-versus-coverage tradeoff: dense input
must be split into smaller source units, not interpreted as clean.

## 0.16 — offline npm advisory matching (2026-12-26)

- Public OSV npm archive from <https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip>:
  SHA-256 `47228f48c8c0fa206f8486872e16126012d335fc7bb4069a3f2b1a79c95c9df9`,
  225,883,969 compressed bytes, 234,865 JSON members, 402,221,708 decoded bytes.
  Database is an ephemeral public snapshot, not shipped in the source tree.
- Actual previously downloaded Juice Shop server npm lockfile, 1,276 dependency
  records, 1,104 distinct package/version pairs; no unsupported inventory rows.
  Optimized Linux CLI processed all 234,865 records directly from ZIP in 3.21 s,
  peak RSS 45,248 KiB (one local run). 175 advisory-version matches across
  51 exact pairs; supplied severity: 7 low, 67 medium, 90 high, 11 critical;
  116 invalid advisory records and 779 withdrawn records reported separately.
  Matches are version metadata, not exploitation, actual install verification
  or a count of independent application vulnerabilities.
- A separate official OSV advisory fetched from
  <https://api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm> matched an older locked
  dependency present in this real lab. In a separate synthetic one-package
  lock metadata control the explicitly listed fixed version no longer matched
  that advisory. No packages installed, application mutated or exploit run.
- Packaged acceptance verifies exact boundary controls, nested and scoped
  package duplicate handling, unsupported coverage and equivalent JSON,
  directory and compressed ZIP inputs.
