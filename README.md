# ICS/SCADA Intrusion Detection Simulator

Isolated **defensive** lab: a simulated 13.8 kV distribution-bus PLC, an authorized HMI, a network TAP/IDS, and an **opt-in** traffic generator used only to exercise detection.

This project is **not** an attack tool. Do not connect it to real industrial control systems, production networks, or any equipment you do not own.

## Ethical-use disclaimer

- Use this repository only on the Docker Compose network defined here (`172.28.0.0/24`).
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
  └─────────────┘                   │  dashboard :8080             │
                                    └──────────────────────────────┘
```

```mermaid
flowchart LR
  HMI["HMI 172.28.0.20<br/>authorized client"] -->|Modbus TCP 502| PLC["PLC 172.28.0.10<br/>pymodbus server"]
  ATT["attacker 172.28.0.30<br/>opt-in profile"] -.->|unauthorized write / flood| PLC
  MON["monitor TAP<br/>detector + dashboard"] -.->|sniff eth0| PLC
```

| Host | IP | Role |
| --- | --- | --- |
| plc | 172.28.0.10 | Modbus/TCP server (sensor simulation) |
| hmi | 172.28.0.20 | Authorized poller |
| monitor | (PLC netns) | IDS TAP + optional Flask UI on port 8080 |
| attacker | 172.28.0.30 | Compose profile `attack` — not started by default |

**Why the monitor shares the PLC network namespace:** Docker bridge networks behave like switches, so a third container would not see unicast Modbus between HMI and PLC. Placing the detector as a sidecar TAP on the PLC interface matches a switch SPAN port on the PLC segment.

## Requirements

- Docker Engine + Docker Compose v2
- Ports `502` and `8080` free on the host (published from the PLC container)

## How to run the normal simulation

```bash
docker compose up -d --build plc hmi monitor
docker compose logs -f plc hmi monitor
```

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

## How detection works

`monitor/detector.py` sniffs `tcp port 502` on the PLC TAP and flags:

1. **UNAUTHORIZED_WRITE** — Modbus FC06/FC16 from an IP that is not the HMI (`172.28.0.20`).
2. **OUT_OF_RANGE** — register values outside the table above (on writes and on read responses).
3. **FLOOD** — 15 or more Modbus requests from one source inside a 2-second window.

Alerts are printed to the console and appended as JSON lines to `logs/monitor/alerts.jsonl`.

### Sample detector output (captured in this lab)

```
============================================================
[ICS-IDS ALERT] 2026-08-26T10:45:05Z
  Type     : UNAUTHORIZED_WRITE
  Severity : HIGH
  Source   : 172.28.0.30
  Target   : 172.28.0.10 (PLC)
  Details  : Modbus FC06 write from unexpected source 172.28.0.30
             (authorized HMI=['172.28.0.20']) to HR0 (bus_voltage_v) value=50000
============================================================

============================================================
[ICS-IDS ALERT] 2026-08-26T10:45:05Z
  Type     : OUT_OF_RANGE
  Severity : HIGH
  Source   : 172.28.0.30
  Target   : 172.28.0.10 (PLC)
  Details  : Write injected out-of-range value: HR0 bus_voltage_v=50000V
             (allowed 13200-13800)
============================================================

============================================================
[ICS-IDS ALERT] 2026-08-26T10:45:09Z
  Type     : FLOOD
  Severity : HIGH
  Source   : 172.28.0.30
  Target   : 172.28.0.10 (PLC)
  Details  : 15 Modbus requests in 2.0s (threshold 15)
============================================================
```

Raw JSONL (also stored in `samples/alerts.jsonl`):

```json
{"timestamp": "2026-08-26T10:45:05Z", "alert_type": "UNAUTHORIZED_WRITE", "severity": "HIGH", "source_ip": "172.28.0.30", "dest_ip": "172.28.0.10", "asset": "plc", "details": "Modbus FC06 write from unexpected source 172.28.0.30 (authorized HMI=['172.28.0.20']) to HR0 (bus_voltage_v) value=50000", "function_code": 6, "register": 0, "value": 50000}
{"timestamp": "2026-08-26T10:45:05Z", "alert_type": "OUT_OF_RANGE", "severity": "HIGH", "source_ip": "172.28.0.30", "dest_ip": "172.28.0.10", "asset": "plc", "details": "Write injected out-of-range value: HR0 bus_voltage_v=50000V (allowed 13200-13800)", "function_code": 6, "register": 0, "value": 50000}
{"timestamp": "2026-08-26T10:45:09Z", "alert_type": "FLOOD", "severity": "HIGH", "source_ip": "172.28.0.30", "dest_ip": "172.28.0.10", "asset": "plc", "details": "15 Modbus requests in 2.0s (threshold 15)", "request_count": 15}
```

## Incident report

```bash
docker compose exec monitor python /app/report_generator.py
```

Writes a Markdown summary to `logs/monitor/incident_report.md` and prints a console recap (time range, counts, types, assets).

Dashboard JSON feed: [http://localhost:8080/api/alerts](http://localhost:8080/api/alerts)

## Layout

```
docker-compose.yml
README.md
shared/ics_config.py
plc/Dockerfile  plc/requirements.txt  plc/plc_server.py
hmi/Dockerfile  hmi/requirements.txt  hmi/hmi_client.py
monitor/Dockerfile  monitor/requirements.txt
monitor/detector.py  monitor/report_generator.py  monitor/app.py  monitor/start.sh
attacker/Dockerfile  attacker/requirements.txt  attacker/attacker.py
samples/alerts.jsonl
logs/   (runtime; gitignored)
```

## Stop

```bash
docker compose down
```

## Contributors

- [Richard Justice Doe](https://github.com/Richard-Justice-Doe) — author
