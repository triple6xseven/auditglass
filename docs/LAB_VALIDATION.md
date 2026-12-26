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
