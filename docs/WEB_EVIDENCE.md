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
capture labels. A group is not a vulnerability count. An empty set is not
proof of protection. Limited/redacted evidence and absent material remain
separate. Authorization, capture provenance and actual service identity
are not established by this report.

This component requires no access to the application source. It is an
analysis/reporting component rather than an autonomous intrusion agent.
