# ICS Assessment Scanner

Authorized asset discovery and weakness assessment for **ICS/OT networks your
organization owns or is contracted to assess**. It finds ICS and management
services and interrogates Modbus devices **read-only**. It reports:

- exposed ICS protocols and unauthenticated Modbus
- cleartext or remote-control services (Telnet, VNC, FTP, HTTP, RDP)
- devices that are **not in your asset inventory**
- CVEs matched from NVD data, flagged when listed in **CISA KEV** (known exploited)

> **Authorized use only.** Active scanning can disturb fragile OT equipment.
> Get the scan approved first ([authorization template](../docs/SCAN_AUTHORIZATION_TEMPLATE.md)),
> schedule it with operations, and lead with the passive sensor on safety-critical segments.

## Three hard gates

No packet is sent until **all three** pass:

1. **Authorization**: `--i-am-authorized` (or `ICS_SCAN_AUTHORIZED=1`).
2. **Scope**: `--scope <CIDR[,CIDR...]>` (or `ICS_SCAN_SCOPE`). **There is no default.**
   Every target is re-checked against the scope, and a scope wider than `/16` is
   refused unless you pass `--allow-large-scope`.
3. **Ticket**: `--ticket <ID>` (or `ICS_SCAN_TICKET`), the approved change or
   authorization record. It is written to the audit log and the report.

Each run appends `scan_start` / `scan_end` entries to `logs/scanner/audit.jsonl`
(operator, ticket, scope, ports, host and finding counts, duration).

## Safe-by-default behavior

- **TCP connect** scans only (full handshake), no raw/SYN packets.
- Banners on FTP/SSH/Telnet are **read only**. Nothing is sent to these services.
- **Read-only** Modbus: Read Device Identification plus one `read_holding_registers`.
  **The scanner never issues Modbus writes.** That writes *would* be accepted
  is reported as a finding, not demonstrated on live equipment.
- Tunable gentleness: `--workers`, `--timeout`, `--host-delay`.

## Run it

```bash
# From the repo root (security/)
python -m scanner.scan --scope 10.20.30.0/24 --i-am-authorized --ticket CHG-1234

# Full assessment: inventory (names, CPEs, unknown-asset detection) + CVE cache
python -m scanner.scan --scope 10.20.30.0/24 --i-am-authorized --ticket CHG-1234 \
    --inventory config/site.toml --cve-cache data/cve_cache.json

# Gentler on sensitive OT: low concurrency, pause between hosts
python -m scanner.scan --scope 10.20.30.0/24 --i-am-authorized --ticket CHG-1234 \
    --workers 4 --timeout 2 --host-delay 0.25
```

Docker:

```bash
docker build -f scanner/Dockerfile -t ics-scanner .
docker run --rm --network host --user "$(id -u):$(id -g)" -v "$PWD/out:/work/logs" \
    ics-scanner --scope 10.20.30.0/24 --i-am-authorized --ticket CHG-1234
```

Outputs: console table, `logs/scanner/findings.jsonl`, `logs/scanner/assessment.md`,
`logs/scanner/audit.jsonl`.

## CVE matching (NVD + CISA KEV)

OT networks are often air-gapped, so CVE data is fetched separately into an
offline cache:

```bash
# On an internet-connected machine (set NVD_API_KEY for faster queries):
python -m scanner.cve_feed update --from-inventory config/site.toml \
    --keyword "schneider electric modicon" --out data/cve_cache.json
python -m scanner.cve_feed show data/cve_cache.json
# Copy data/cve_cache.json to the scanning host and pass --cve-cache.
```

Only the keywords and CPE names you choose are sent to NVD. Nothing about your
network leaves the machine.

Each CVE finding states how confident the match is:

| Confidence | Meaning | Severity |
| --- | --- | --- |
| `exact` | Inventory CPE matched vendor+product and the version is in the vulnerable range | NVD severity; **CRITICAL** if in KEV |
| `version` | Vendor/product inferred from the device banner, version in range | NVD severity; CRITICAL if in KEV |
| `product` | Vendor/product matched but the version could not be compared | "Possibly affected"; capped at MEDIUM (HIGH if in KEV) |

**For accurate results, put a `cpe = "cpe:2.3:..."` on each `[[assets]]`
entry in `site.toml`.** Device banners are often too vague for exact matching.
Hand-curated advisories can also go in [signatures.py](signatures.py).

## Nmap cross-check (optional)

For deeper protocol fingerprinting inside the same approved scope, Nmap's
ICS scripts are read-only and widely used:

```bash
nmap -sT -Pn -p 502,102,44818,47808 --script modbus-discover,s7-info,enip-info,bacnet-info 10.20.30.0/24
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/
```
