# ICS Assessment Scanner

Authorized asset discovery and vulnerability assessment for **networks your
organization owns or is contracted to assess**. It finds **every device** on the
network, identifies the software each one runs, and reports that software's
known vulnerabilities, all **read-only**.

## How it works

**1. Find every device.** Each address in scope gets a ping, a quick
connection attempt on a couple of common ports, and a check of the
operating system's ARP table. The ARP table catches devices on the local network
even when their firewall drops everything. Devices with no open services are
still listed, with how they were found.

**2. Examine each device.** For each device it records:
- which services answer: about 50 in the **standard** profile, about 130 in **thorough**;
- the **software and version** each service announces, such as SSH/FTP/SMTP
  greetings, the web server's `Server` header (one plain `HEAD /` request),
  the MySQL/MariaDB greeting and the TLS version;
- Modbus device identity;
- the network name (reverse DNS), the MAC address and the network-card maker (IEEE OUI).

**3. Check for problems:**
- **Risky exposed services:** for example Telnet, VNC, Docker API, Redis/MongoDB/
  Elasticsearch, SMB, RDP, industrial protocols (Modbus, S7, DNP3, EtherNet/IP,
  IEC-104, BACnet, …), cleartext logins and outdated TLS.
- **Built-in version checks**, which work offline: well-known critical flaws such
  as the vsftpd 2.3.4 backdoor, Apache 2.4.49/2.4.50, OpenSSH regreSSHion, the
  Exim 4.87–4.91 remote command execution and IIS 6.0 WebDAV.
- **The full NIST vulnerability database (NVD):** every CVE for the detected
  product and version, flagged CRITICAL when CISA lists it as **actively
  exploited (KEV)**.
- **Devices not in your asset inventory.**

Tested in the lab against a real Apache 2.4.49 server. The scanner identified it
from its header and matched 99 known vulnerabilities, 3 of them actively exploited.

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

- **TCP connect** scans only (full handshake), no raw/SYN packets. Ping uses the
  operating system's unprivileged ping socket where allowed.
- Banners on FTP/SSH/Telnet/SMTP/MySQL are **read only**. Nothing is sent to
  these services. Web ports get a single `HEAD /` request.
- Each device gets **one connection at a time**. No logins or passwords are tried.
- **Read-only** Modbus: Read Device Identification plus one `read_holding_registers`.
  **The scanner never issues Modbus writes.** That writes *would* be accepted
  is reported as a finding, not demonstrated on live equipment.
- Tunable gentleness: `--per-host` (connections to one device at a time), `--workers` (overall), `--timeout`.
- `--profile all` checks every TCP port (1-65535); device names come from DNS, NetBIOS and mDNS.

## Run it from the web console (Scan now button)

The console (`console/`) wraps this scanner in a web page. Nothing is scanned
until someone fills in the addresses and ticket, ticks the authorization box,
clicks **Scan now** and confirms. Run it on an **assessment host** (not the
passive sensor). No IP addresses need configuring: it detects the network the
host is on and suggests it.

```bash
docker build -f console/Dockerfile -t ics-console .
docker run -d --name ics-console --network host \
  -e DASHBOARD_USER=soc -e DASHBOARD_PASSWORD_HASH='<hash>' \
  -e DASHBOARD_TLS_CERT=/tls/console.crt -e DASHBOARD_TLS_KEY=/tls/console.key -v /opt/ics/tls:/tls:ro \
  -e SCAN_ENABLED=1 \
  -e SCAN_INVENTORY=/etc/ics/site.toml -v /opt/ics/site.toml:/etc/ics/site.toml:ro \
  -e SCAN_CVE_CACHE=/data/cve_cache.json -v /opt/ics/data:/data:ro \
  -v ics-console-data:/var/lib/ics-console \
  ics-console
# Password hash: docker run --rm -it ics-console python /app/app.py hash-password
```

Which addresses it accepts:

| `SCAN_ALLOWED_SCOPES` | Allowed targets |
| --- | --- |
| not set / `auto` (default) | Any private network (10.x, 172.16–31.x, 192.168.x, 100.64.x, IPv6 ULA) plus any network the host is directly connected to. Public internet addresses are refused. |
| CIDR list, e.g. `10.20.30.0/24,10.20.40.0/24` | Only those ranges. Use this to lock the console to specific plant networks, or to allow a public range your company owns. |

`SCAN_DEFAULT_SCOPE` optionally overrides the pre-filled suggestion. The console
runs one scan at a time with a time limit (`SCAN_MAX_SECONDS`, default 3600),
records the logged-in user as the operator, and keeps results, reports and the
audit log in `/var/lib/ics-console/scans`.

**Speed:** only addresses where a device was found get examined. A /24 lab
network (254 addresses, 5 devices) took **1 min 42 s** in gentle mode with the
standard profile. On a routed network (no ARP), a device that answers neither
ping nor the quick port check can be missed. The **thorough** profile uses more
quick-check ports and examines every port on every device found. From the
command line, `--probe-silent` examines every address as if a device were
there, which is much slower.

**Vulnerability data in the console:** the Scan tab has an **Update now** button.
It downloads NVD CVEs for the software the scanner recognises, plus your
inventory CPEs, the CISA KEV list and the IEEE network-card maker list
(about 2 minutes; set `NVD_API_KEY` for faster downloads). Until then, scans
use the built-in checks only.

## Run it from the command line

```bash
# From the repo root (security/)
python -m scanner.scan --scope 10.20.30.0/24 --i-am-authorized --ticket CHG-1234

# Full assessment: inventory (names, CPEs, unknown-asset detection) + CVE cache
python -m scanner.scan --scope 10.20.30.0/24 --i-am-authorized --ticket CHG-1234 \
    --inventory config/site.toml --cve-cache data/cve_cache.json

# Gentler on sensitive OT: low concurrency, pause between hosts
python -m scanner.scan --scope 10.20.30.0/24 --i-am-authorized --ticket CHG-1234 \
    --workers 64 --per-host 4 --timeout 2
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
#   --common  CVEs for software the scanner recognises (SSH, web, FTP, mail, databases)
#   --oui     network-card maker names
python -m scanner.cve_feed update --common --oui --from-inventory config/site.toml \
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
