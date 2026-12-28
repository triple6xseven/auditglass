# External-response evidence review

`web-evidence` consolidates response-header evidence without requiring the
service's code. Supply only authorized, locally captured response headers
or privacy-filtered browser header envelopes. This command does not contact
any target or discover endpoints; it does not demonstrate exploitability.

```text
auditglass web-evidence --case CLIENT-01 --capture HOME home.txt --capture API api.txt --missing ACCOUNT --output evidence.json
```

Each label is an opaque identifier chosen by the operator. Do not put
credentials or personal identifiers in labels. Up to 32 labels and 64 KiB
per capture are admitted; missing evidence is explicit. Malformed captures
reject the batch rather than silently dropping a record. Output is a new
file only. The report retains existing sanitized header observations and
coverage markers per capture, grouping the observed rule IDs by distinct
capture labels. Schema 2 adds an optional HTTP status and provenance for each
capture: raw status line, unedited projection claim, limited projection,
not recorded, or not supplied. A status-less capture never inherits an
invented 200; an edited/limited projection has no assessed HTTP status.
An observed 401/403 or 200 alone does not establish access control.
A group is not a vulnerability count. An empty set is not
proof of protection. Limited/redacted evidence and absent material remain
separate. Authorization, capture provenance and actual service identity
are not established by this report.

This component requires no access to the application source. It is an
analysis/reporting component rather than an autonomous intrusion agent.

## Compare two supplied evidence reports

```text
auditglass web-evidence-compare --before previous.json --after current.json --output comparison.json
```

This accepts schema-2 web-evidence reports of one matching case. It compares
observed rule IDs by capture label, not a global count; status codes are
comparable only from the same supported provenance class (raw status line
or projection claim). Missing, absent or limited opposite capture evidence
prevents a one-sided observation from being treated as an ordinary delta.
`before_only` and `after_only` describe observations, not fixes or regressions.
For example, a response can change from HTML to JSON, making a document rule
no longer applicable without a security control being added. Report source
identity and equivalent request conditions are not established. No network
requests, target discovery or exploitability assessment is performed.
