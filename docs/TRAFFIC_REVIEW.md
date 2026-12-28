# Offline HTTP traffic review

Use an explicitly exported HAR from an authorized application. Prefer a sanitized HAR export and keep the original private. The original file is not modified, retransmitted or replayed. The JSON report contains entry numbers, fixed HTTP-method categories, recorded numeric response statuses, timings and counts. No URL, headers, cookies, IP address, response body or arbitrary metadata is copied from the archive.

```
auditglass traffic-review --case example --har capture.har --output traffic.json
```

HAR 1.1 and 1.2, up to 8 MiB and 4096 entries. Status 0 means no response status was recorded. An unknown request method is OTHER. Invalid archives fail with a static error message; no partial report is produced.

An optional status contract supplies explicit operation/role labels and one-based archive entry numbers. Labels must be opaque ASCII IDs, not copied secrets. For example, given an archive with three independently captured ordinary requests:

```json
{"schema":1,"cases":[
  {"operation":"read-summary","role":"admin","entry":1,"expected_status":200},
  {"operation":"read-summary","role":"guest","entry":2,"expected_status":401},
  {"operation":"read-summary","role":"member","entry":null,"expected_status":200}
]}
```

```
auditglass traffic-review --case example --har capture.har --contract contract.json --output contract-report.json
```

The optional contract report distinguishes match, mismatch, not_supplied, and status_unavailable. Duplicate operation/role pairs and reused or out-of-range entry numbers are rejected. At most 256 contract rows are accepted. The JSON report contains the operator's labels; use non-sensitive labels.

Status alone is not proof of an authorization decision, identity, data access, a vulnerability, or remediation. The report does not verify that a label is correct. Contract mismatches are observations only; no requests are generated. A successful CLI exit means the report was generated, not that every contract matched.
