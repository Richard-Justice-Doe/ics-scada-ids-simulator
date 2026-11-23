# Active Scan Authorization

The asset owner fills this in before any active scan (`scanner/`) is run.
The ticket or reference number goes into `--ticket` and appears in the scan's
audit log and report.

| Field | Value |
| --- | --- |
| Reference / ticket number | |
| Requested by (name, team) | |
| Asset owner approving (name, role) | |
| Operations lead consulted (name) | |
| Site / plant | |
| **Exact scope** (CIDRs / hosts) | |
| **Excluded hosts** (safety systems, fragile legacy devices) | |
| Ports / checks | Default ICS + management ports / custom: |
| Modbus read-only probe allowed? | Yes / No |
| Rate settings | `--workers __ --timeout __ --host-delay __` |
| Scan window (date, start and end, timezone) | |
| Scanning host (IP, owner) | |
| Rollback / stop contact during the scan | name, phone |

## Conditions

- The scan stays strictly inside the scope above. The tool refuses anything else.
- Safety instrumented systems (SIS) and devices marked fragile are excluded,
  unless the OT engineer approves them in writing.
- Operations watches the HMIs during the scan. On any abnormal behavior,
  stop the scan (Ctrl-C) and call the stop contact.
- Results are confidential and stored only in: ____________________.

## Sign-off

| Role | Name | Signature | Date |
| --- | --- | --- | --- |
| Asset owner | | | |
| Operations lead | | | |
| Security lead | | | |
