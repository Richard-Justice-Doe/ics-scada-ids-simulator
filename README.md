# ICS/SCADA Intrusion Detection

**Defensive** ICS/OT security toolkit with two parts:

1. **A Docker lab** (this directory): a simulated 13.8 kV distribution-bus PLC, an authorized HMI, the passive IDS, a honeypot canary, and an **opt-in** traffic generator for exercising detection.
2. **Production tooling** for networks you own or are authorized to assess:
   - [sensor/](sensor/): passive Zeek + Suricata + Modbus IDS stack for a SPAN/TAP port
   - [honeypot/](honeypot/): canary decoys
   - [scanner/](scanner/): scoped, read-only vulnerability assessment
   - [integrations/](integrations/): SIEM hookup
   - [docs/](docs/): deployment guide, IR playbook, scan authorization template

## Ethical-use disclaimer

- Run the lab only on the Docker Compose network defined here (`172.28.0.0/24`).
- Run the sensor, canary and scanner only on networks you own or have written authorization to assess.
- The traffic generator (`attacker/attacker.py`) **refuses any target other than** `172.28.0.10` (the lab PLC).
- Do not point these scripts at real substations, plants, BMS, or third-party hosts.
- Simulated “attacks” are ordinary Modbus/TCP reads and writes against a fake PLC so students can watch the detector. They are not exploits.
- If you are not sure whether a target is in-scope: **stop**.

## Architecture

```
                    ics-lab bridge  172.28.0.0/24
  ┌─────────────┐                   ┌──────────────────────────────┐
  │ HMI         │   Modbus/TCP      │ PLC  172.28.0.10:502         │
  │ 172.28.0.20 │ ───────────────►  │  holding registers           │
  └─────────────┘                   │  (voltage/current/freq/brk)  │
                                    │                              │
  ┌─────────────┐  opt-in profile   │  monitor sidecar (SPAN/TAP)  │
  │ attacker    │ ───────────────►  │  shares PLC netns            │
  │ 172.28.0.30 │                   │  scapy sniff tcp/502         │
  └─────────────┘                   └──────────────────────────────┘
  ┌─────────────┐  "Scan now"        ┌──────────────────────────────┐
  │ console     │ ───────────────►  │ canary 172.28.0.40 (decoy)   │
  │ (auto IP)   │  web UI :8080     └──────────────────────────────┘
  └─────────────┘
```

```mermaid
flowchart LR
  HMI["HMI 172.28.0.20<br/>authorized client"] -->|Modbus TCP 502| PLC["PLC 172.28.0.10<br/>pymodbus server"]
  ATT["attacker 172.28.0.30<br/>opt-in profile"] -.->|unauthorized write / flood| PLC
  MON["monitor TAP<br/>detector (listen-only)"] -.->|sniff eth0| PLC
  CON["console (auto IP)<br/>web UI + Scan now"] -.->|on-demand scan| PLC
  CON -.-> CAN["canary 172.28.0.40<br/>decoy"]
```

| Host | IP | Role |
| --- | --- | --- |
| plc | 172.28.0.10 | Modbus/TCP server (sensor simulation) |
| hmi | 172.28.0.20 | Authorized poller |
| monitor | (PLC netns) | Passive IDS TAP; never sends traffic |
| attacker | 172.28.0.30 | Compose profile `attack` — not started by default |
| canary | 172.28.0.40 | Honeypot on an unused IP — any connection is a CRITICAL alert |
| console | assigned automatically | Web interface at http://localhost:8080: alerts in plain English and the **Scan now** button |

**Why the monitor shares the PLC network namespace:** Docker bridge networks behave like switches, so a third container would not see unicast Modbus between HMI and PLC. Placing the detector as a sidecar TAP on the PLC interface matches a switch SPAN port on the PLC segment.

## Requirements

- Docker Engine + Docker Compose v2
- Ports `502` and `8080` free on the host (published on `127.0.0.1` only)

## How to run the normal simulation

```bash
docker compose up -d --build plc hmi monitor canary console
docker compose logs -f plc hmi monitor
```

Then open **http://localhost:8080**.

The detector spends its first 60 s **learning** the HMI's normal traffic
(`DETECTOR_MODE=learn`), then switches to **enforce** and flags anything new.
Wait for the `BASELINE_LEARNED` message before running the attack demo.

Expected PLC output (values stay inside the normal band and update every 3–5 s):

```
2026-08-26 10:34:18 [INFO] PLC simulator starting on 0.0.0.0:502 (lab only — not real equipment)
2026-08-26 10:34:18 [INFO] register update ts=2026-08-26T10:34:18Z bus_voltage_v=13490V line_current_a=98A frequency_centihz=6005cHz breaker_closed=1bool
2026-08-26 10:34:18 [INFO] Server listening.
```

Expected HMI output (operator view, ~3 s poll):

```
2026-08-26 10:35:33 [INFO] Connected to PLC 172.28.0.10:502
2026-08-26 10:35:33 [INFO] HMI reading  Bus voltage=13525 V | Line current=113 A | Grid frequency (centi-Hz)=60.20 Hz | breaker=CLOSED
```

The detector should stay quiet during this phase. Dashboard: [http://localhost:8080](http://localhost:8080)

### Holding-register map (normal ranges)

| HR | Signal | Normal range |
| --- | --- | --- |
| 0 | Bus voltage | 13200–13800 V |
| 1 | Line current | 40–180 A |
| 2 | Frequency | 5950–6050 cHz (59.50–60.50 Hz) |
| 3 | Feeder breaker | 1 (closed) |

## How to run the attack demo (opt-in)

The generator is **not** started by `docker compose up`. It is a separate profile.

Unauthorized out-of-range write (false voltage):

```bash
docker compose --profile attack run --rm --no-deps attacker python -u attacker.py --mode inject
```

Request flood (DoS-style pattern against the lab PLC only):

```bash
docker compose --profile attack run --rm --no-deps attacker python -u attacker.py --mode flood --duration 8
```

Any `--target` other than `172.28.0.10` is refused:

```
[ERROR] Refusing to run: target 8.8.8.8 is not the isolated lab PLC (172.28.0.10).
```

Touch the honeypot canary from inside the lab:

```bash
docker compose exec hmi python -c "import socket; socket.create_connection(('172.28.0.40', 502), 3).close()"
```

## How detection works

`monitor/detector.py` captures `tcp port 502` on the PLC TAP and feeds
`monitor/engine.py`. TCP segments are reassembled per flow
(`shared/modbus.py`), so Modbus frames split across packets or retransmitted
are handled correctly. Every alert carries a **MITRE ATT&CK for ICS** technique where one applies.

| Alert | Severity | Trigger | ATT&CK |
| --- | --- | --- | --- |
| `UNAUTHORIZED_WRITE` | HIGH | Any write function code (5/6/15/16/21/22/23) from a host not in `authorized_writers` | T0855 |
| `OUT_OF_RANGE` | HIGH | A write sets a register outside its configured safe range | T0836 |
| `PROCESS_VALUE_OUT_OF_RANGE` | MEDIUM | A read response contains an out-of-range value (address taken from the matching request) | — |
| `DEVICE_RESTART` / `FORCE_LISTEN_ONLY` | CRITICAL | FC8 diagnostics that knock a device offline | T0816 / T0814 |
| `ENGINEERING_COMMAND` | CRITICAL / HIGH | Schneider UMAS program download/upload or PLC start/stop. CRITICAL from non-engineering hosts; HIGH from engineering hosts outside a maintenance window | T0843 / T0845 / T0858 |
| `RECON_DEVICE_ID` | MEDIUM | Device identification (FC43/FC17) from an unknown host | T0888 |
| `RECON_SCAN` | MEDIUM | Burst of exception responses to one client (function-code/address scanning) | T0846 |
| `FLOOD` | HIGH | 15+ requests from one source within 2 s | T0814 |
| `NEW_DEVICE` / `NEW_TALKER` / `NEW_FUNCTION_CODE` | HIGH / MEDIUM | Traffic not seen during the baseline learning period | — |
| `HONEYPOT_TOUCH` | CRITICAL | Any connection to the canary (`honeypot/canary.py`) | T0846 |

Alerts go to the console, to `logs/monitor/alerts.jsonl`, and optionally to
Slack/Teams/webhook and syslog (`shared/notify.py`, with severity threshold and dedupe).

### Example alert (format)

```
============================================================
[ICS-IDS ALERT] 2026-08-26T10:45:05Z
  Type     : UNAUTHORIZED_WRITE
  Severity : HIGH
  Source   : 172.28.0.30
  Target   : 172.28.0.10 (plc)
  ATT&CK   : T0855 Unauthorized Command Message
  Details  : Modbus write_single_register (FC6) from non-authorized host 172.28.0.30 to HR0 values=[50000] (authorized writers=['172.28.0.20'])
============================================================
```

The JSONL record holds the same fields plus `product`, `sensor`, an `attack`
object, and rule-specific fields such as `function_code`, `register` and `values`.
`samples/alerts.jsonl` shows the older, pre-ATT&CK format.

## Incident report

```bash
docker compose exec monitor python /app/report_generator.py
```

Writes a Markdown summary to `logs/monitor/incident_report.md` and prints a console recap (time range, counts, types, assets).

## Run the console on a Windows laptop (no Docker)

Use this to assess a real network you are authorized to scan, with the AI analyst built in:

```powershell
.\run-console.cmd            # or: powershell -ExecutionPolicy Bypass -File .\run-console.ps1
```

On first run it creates a Python environment, asks you to choose a console password
(user `admin`), and downloads the Ollama model (`qwen3:1.7b` by default; use
`-Model qwen3:8b` or larger on a machine with more RAM or a GPU). It then opens
**http://127.0.0.1:8090**.

1. **Scan network** → **Update now** (one time, needs internet): downloads the NVD and CISA KEV
   vulnerability data. Without it, only the built-in checks run.
2. Enter the network range, the approval/ticket number, tick **authorized**, then **Scan now**.
3. **Devices** tab: every device found, its services and vulnerabilities, and the AI's
   **What to fix first** review, ready about a minute after the scan.

- Data (scans, reviews, vulnerability database, password hash) is kept in `%LOCALAPPDATA%\ICS-Console`,
  outside the repo.
- `-Inventory site.toml` names your known devices and flags unknown ones. `-Bind <laptop-ip>` shares
  the console on the LAN; put TLS in front first.
- Discovery uses Windows' own ARP table and ping (no admin rights needed). Run it from a laptop
  plugged into the segment you assess: devices behind firewalls or routers may not answer.

### Custom searches and the live view

"What to look for" on the Scan tab limits a scan to one kind of device: servers, Wi-Fi access
points, routers/switches/firewalls, industrial controllers, cameras, printers or workstations
(`--target servers|access_points|network|controllers|cameras|printers|workstations` on the CLI).
Every address is still swept, but with the Standard profile only the ports that kind of device uses
are checked, so the scan is quicker. Only devices whose evidence matches are reported, and each one
says why it matched (open ports, network-card maker, web page title, name). A device that shows
no evidence is never claimed. Access points are mostly recognised by maker, so run "Update
vulnerability data" first to load the network-card maker list.

While a scan runs, the "Live: found so far" table shows each device as it is found, its open ports
as they appear and what it looks like. In a custom search, matches are highlighted.

### Watch the network: scheduled scans, change alerts and fix tracking

**Repeat this scan on a schedule** saves the scan form as an hourly, daily or weekly run. A schedule
is a standing authorization: it needs the same scope check, ticket and "I am authorized" box as a
manual scan, plus an end date (at most a year). After that date it stops by itself. Runs go through
the normal scan path (one at a time, audit log). A run missed while the console was off is skipped,
not caught up later, so a plant never gets a surprise scan at start-up. Each finished run is
compared with the previous run of the same schedule: new and missing devices, newly opened or closed
ports, new and fixed problems. These comparisons show under **Watch the network**. Set
`CHANGE_WEBHOOK_URL` to also post them to Slack, Teams or any JSON webhook.

On every problem in the scan results you can **Mark fixed** or **Accept risk** (with a reason).
A "fixed" mark is only trusted once a later active scan has looked at that device and port again.
It then shows *verified* or *still there*. Traffic captures never verify a fix. The AI review is
told which fixes were verified, which did not work, and which risks were accepted, so it stops
pushing accepted risks and puts failed fixes first.

**Re-scan this device** (on a device in recent scan results) checks just that device again with
the same ticket and settings, so you can confirm a fix in minutes. It only works for scans up to 30
days old; after that, start a new scan with a current ticket.

### Security report for managers

**Ask AI → Security report** writes a 7 to 90 day report covering the state of the network, what
changed (scheduled scans), sensor activity, fix tracking and the top priorities from the latest
AI review. The figures and tables are computed from the data. The AI writes only the summary at the
top, and that summary is checked: if it mentions any number or date that is not in the data, it is
withheld and a rule-based summary is used instead. Open the report and print it to PDF, or download
it as Markdown.

**Weekly report** (Ask AI tab): turn it on and pick a day and hour. The same report is then written
automatically and, if `CHANGE_WEBHOOK_URL` is set, its summary is posted there.

### More tools on the Devices and Scan tabs

- **Export CSV**: devices and findings as spreadsheet files for Excel. Cells that start with
  `= + - @` are quoted so a spreadsheet never runs them as formulas.
- **Explain this device**: opens Ask AI with a question about that one device.
- **Scan presets**: built-in presets (PLC audit, Wi-Fi access point check, server sweep, full inventory, …) and your own,
  saved in the browser. A preset fills in the form. Scope, ticket and "authorized" are never saved.
- **Desktop notifications**: click *Turn on desktop notifications* to get a browser notification when
  a scan finishes or a scheduled scan finds changes or a possible rogue device.
- **Network map** (Devices tab): devices grouped by kind, coloured by their worst problem, with devices missing from the inventory drawn larger.
- **Firmware tracking**: the firmware version a scan reads from each device is recorded, and changes
  between scans are reported. Add `[[firmware]]` entries (`model`, `latest`, optional `vendor`) to
  site.toml to flag devices behind the version you expect.
- **Default-password risk**: a device whose make is known to ship with a default password, and which
  has a management port open, gets a MEDIUM "check that the default password was changed" finding.
  The scanner **never tries to log in** and contains no passwords: confirm on the device itself.

### Rogue devices and maintenance windows

Scheduled scans flag a **rogue device** when it is not in the `-Inventory` list, when it looks like
an access point or network device that nobody listed, or when its network-card maker has never been
seen on this network before. Each alert says which of these applied.

**Maintenance windows** (Watch the network) are times when the plant must not be scanned, for
example during a batch run or Monday 06:00 to 08:00. Scheduled runs that fall inside a window are
skipped and logged, a schedule cannot be set inside one, and a manual scan asks you to confirm.

### Compliance view (IEC 62443 / NIST CSF 2.0)

The **Compliance** tab maps each finding to IEC 62443-3-3 system requirements and NIST CSF 2.0
outcomes, so you can see which controls have open gaps. A control with no findings shows *no gaps
found*, never *compliant*: a scan cannot prove compliance, it can only show problems it saw.

### Audit log and user roles

Every scan, capture, schedule change, fix mark, report and user change is written to `audit.jsonl`
as a **hash chain**: each entry includes the hash of the one before, and a scan's entry includes
the SHA-256 of its findings, device list and report. **Scan network → Audit log → Verify** shows
whether any entry was changed or removed. The log can be downloaded for an auditor.

The console has three roles. The built-in user (`admin`) is an admin. Add others in **Help → Users**.

| Role | Can do |
|---|---|
| viewer | see everything, Ask AI |
| engineer | also scan, upload captures, mark fixes, re-scan, write reports, download the audit log |
| admin | also manage schedules, maintenance windows, the weekly report, the vulnerability database and users |

The server enforces roles, not just the page. Only password hashes are stored, in `users.json`.

### Several customer sites (multi-site)

Give each site its own data folder so results never mix:

```powershell
.\run-console.ps1 -Site "Plant A"                  # %LOCALAPPDATA%\ICS-Console\sites\plant-a
.\run-console.ps1 -Site "Plant B" -Port 8091       # both can run at the same time
.\run-console.ps1 -ListSites
```

Each site has its own scans, AI memory and reviews, schedules, maintenance windows, audit log and
user accounts. A `site.toml` inside the site's folder is used as its inventory automatically. The
Python environment, the console password and the vulnerability database are shared. Every scan
records its site name, and the CSV files are named after the site. The first start marks the folder
with a `site.json` file. A console started for a different site, or with no site, refuses to open
a marked folder. Without `-Site`, everything works as before in `%LOCALAPPDATA%\ICS-Console`.

### Plants that do not allow scanning: analyse a traffic capture

On the **Scan network** tab, **Analyse a traffic capture** accepts a `.pcap` or `.pcapng` file.
Record it with Wireshark, `dumpcap` or `tcpdump` on a switch mirror (SPAN) port or a tap. Nothing
is sent to the network ([scanner/capture.py](scanner/capture.py)). The analysis finds:

- every device that sent traffic, with its MAC address and the services it answered on;
- who talks to whom, and which hosts send Modbus requests to each controller;
- Modbus writes, controller engineering commands (UMAS), restarts, scanning and floods,
  using the passive sensor's detection engine;
- industrial devices that talk to the internet, and industrial protocols reached from it.

Results appear like a scan's: on the Devices tab, in the downloadable report, and in the AI review.
A capture is compared only with earlier captures, because it shows only what was active while it
ran. Add `[clients] authorized_writers` to the `-Inventory` site.toml so writes from any other host
are flagged as unauthorized. Without that list, every writer is listed for you to confirm.

The uploaded file is deleted after analysis. Its SHA-256 hash is recorded in the audit log.
`CAPTURE_MAX_MB` (default 1024) limits the upload size.

## AI incident summaries (optional, local Ollama)

The `analyst` service ([analyst/](analyst/)) groups related alerts into incidents
(same source and target, no gap longer than 30 s). About 30 s after an incident's
last alert, it asks a local [Ollama](https://ollama.com) model for a plain-English
summary and next steps. The results appear on the console's **Incidents** tab.

- **Advisory only.** Severity comes from the detection rules. The model cannot raise,
  lower or hide anything, and every summary is labelled with who wrote it.
- **Works without a model.** If Ollama is unreachable or answers badly, the incident
  gets a rule-based summary instead, along with the reason the AI summary failed.
- **Local only.** Alerts are sent only to the Ollama server on this machine
  (`host.docker.internal:11434`).

```bash
ollama pull qwen3:1.7b                          # default; fits an 8 GB laptop next to the lab
docker compose up -d --build analyst console
OLLAMA_MODEL=qwen3:8b docker compose up -d analyst    # bigger model if you have the RAM/GPU
OLLAMA_MODEL= docker compose up -d analyst            # rule-based summaries only
```

One-off run over any alert log: `python -m analyst.run --once --alerts logs/monitor/alerts.jsonl --out incidents.jsonl --model qwen3:1.7b`

### How the AI learns your site

The model is never retrained, and nothing leaves the machine. Instead, every scan
review is given what is already known about the site:

- **Vetted fix guidance** ([analyst/fixguide.py](analyst/fixguide.py)). Each finding
  is matched to a plant-safe guide entry with a first step for this week, a lasting
  fix, what to check before changing anything, and the IEC 62443 / NIST / CIS
  reference. The AI builds its advice from these entries, and the console shows them
  under **Safe way to fix it**.
- **Progress since the last scan.** Each scan is compared with the previous scan of
  the same devices. The review lists what was fixed, what is new, what is still
  open, and which devices appeared or stopped answering.
- **Your notes and ratings.** On the Devices tab, add notes about the site or a
  device (for example "192.168.1.1 is the ISP router"). Rate each recommendation
  **Helpful** or **Not right**. The next review receives the notes and avoids advice
  you marked wrong. These are stored in `ANALYST_MEMORY_DIR` (on Windows, in
  `%LOCALAPPDATA%\ICS-Console\analyst`).

## The web console

Open **http://localhost:8080**. It has three tabs:

- **Alerts**: every alert in plain English. Each one shows *what it means*
  and *what to do*. Use the colored cards to filter by severity, plus search
  and a type filter. Repeats of the same alert (same type, source and target
  within 10 minutes) are grouped into one card with a count. The badge at the
  top shows whether the sensor is still learning or already watching. The list
  updates every 5 seconds.
- **Scan network**: finds **every device** on the network (ping, quick port
  check and ARP table) and identifies the software and version each one runs.
  It then lists each device's problems: risky exposed services, built-in checks
  for well-known critical flaws, and every matching CVE from the NIST database.
  Actively exploited ones (CISA KEV) are flagged CRITICAL. Results are shown
  **one card per device**, with its maker, type and software. The **Update now**
  button downloads the vulnerability data, which needs internet access.
  A scan starts **only when you click "Scan now"**:
  1. Enter the addresses and an approval/ticket number.
  2. Tick "I confirm I am authorized".
  3. Click **Scan now** and confirm in the popup.

  No addresses are configured anywhere. The console detects the network it is
  connected to and pre-fills it, and the network appears as a chip you can
  click. You can also type any private network (10.x, 172.16–31.x, 192.168.x).
  Public internet addresses are refused unless an administrator allows them
  with `SCAN_ALLOWED_SCOPES`. The same setting can also *narrow* scanning to
  specific ranges. Ranges bigger than a /16 are refused, which guards against typos.
  Addresses that never answer are skipped after a few tries, so a whole /24 takes
  a few minutes. A progress bar shows how many addresses have been checked.
  The results list each problem
  with **How to fix** advice and a downloadable report. Previous scans are kept
  in a history table, and every scan is written to an audit log. The
  confirmation box clears after each scan, so every scan needs a fresh confirmation.
- **Help**: what the severity colors mean and what to do on a High or Critical alert.

The lab console runs without a login on localhost only. Real deployments
require `DASHBOARD_USER` and `DASHBOARD_PASSWORD_HASH`
(`python monitor/app.py hash-password`) and should use TLS. The JSON feed is
at `/api/alerts`.

On a production **sensor** the Scan tab is disabled (`SCAN_ENABLED=0`),
because the sensor must never send traffic. To scan, run `console/` on a
separate assessment host. See [scanner/README.md](scanner/README.md).

## Using it on a real network (authorized use only)

| Goal | Use | Guide |
| --- | --- | --- |
| Detect intruders on an OT segment (passive) | `sensor/` stack: Zeek + ICSNPP, Suricata + ICS rules, this Modbus engine, pcap ring buffer | [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) |
| Catch scanners/intruders with near-zero false positives | `honeypot/` canary on unused OT IPs | [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) |
| Find vulnerable and unknown assets (active, scoped) | `scanner/` with NVD/KEV CVE cache and asset inventory | [scanner/README.md](scanner/README.md) |
| Central alerting, endpoint monitoring | Wazuh rules + Sysmon guidance | [integrations/README.md](integrations/README.md) |
| Respond to alerts | IR playbook | [docs/INCIDENT_RESPONSE.md](docs/INCIDENT_RESPONSE.md) |
| Approve an active scan | Authorization form | [docs/SCAN_AUTHORIZATION_TEMPLATE.md](docs/SCAN_AUTHORIZATION_TEMPLATE.md) |

Site settings (authorized writers, assets, safe ranges, maintenance windows,
notifications) live in one TOML file. See [config/site.example.toml](config/site.example.toml).

**Active ICS scanning can disrupt fragile equipment. Scope tightly and
coordinate with the asset owner.**

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/
```

CI (`.github/workflows/ci.yml`) runs the tests and validates both compose files.

## Layout

```
docker-compose.yml          lab: plc, hmi, monitor, canary, attacker (opt-in)
config/site.example.toml    site configuration for real deployments
shared/                     ics_config (lab), site_config, modbus parser, alerts, notify, scope
monitor/                    detector (capture), engine (rules), baseline, report,
                            app.py + ui/ (web console), scan_runner.py (Scan now button)
console/                    image for the web console with the scanner built in
honeypot/                   canary decoy
sensor/                     production stack: Zeek, Suricata + ICS rules, eve bridge, pcap
scanner/                    scoped assessment: discover, assess, CVE feed, inventory
integrations/               Wazuh rules/agent config, Sysmon guidance
docs/                       deployment, IR playbook, scan authorization
plc/ hmi/ attacker/         lab simulation services
tests/                      pytest suite
logs/                       runtime output (gitignored)
```

## Stop

```bash
docker compose down
```

## Contributors

- [Richard Justice Doe](https://github.com/Richard-Justice-Doe) — author
