# Real deployment on one PC (home pilot → company)

Runs the whole toolkit for real on **one dedicated PC**: the passive sensor,
the scan console, a canary and the offline AI analyst. Prove it on a network
you own (your home network), then move the same setup to the company once it
is approved.

> Scan only networks you own or have written permission to scan. At home that
> is your own network. At the company it needs approval first
> ([authorization template](SCAN_AUTHORIZATION_TEMPLATE.md)).

## What you need

| Item | Why | Notes |
| --- | --- | --- |
| Spare PC, 4+ cores, **16 GB RAM**, 256 GB+ SSD | Runs everything | 8 GB works with the small AI model (`qwen2.5:3b-instruct`) |
| Ubuntu Server 24.04 LTS | Host OS | Any Linux with Docker works |
| **Second network port** (USB 3 gigabit adapter is fine) | Capture port for the sensor, no IP | Without it the sensor only sees the PC's own traffic |
| **Managed switch with port mirroring** (5–8 port "smart" switch) | Copies all LAN traffic to the capture port | This is the home version of a company SPAN port |
| GPU with 8 GB VRAM (optional) | AI triage in seconds instead of ~1 min | NVIDIA + `nvidia-container-toolkit` |

## Layout

```
  Internet ── Router 192.168.1.1
                 │
          ┌──────┴──────────── managed switch ─────────────┐
          │ port 1: router                                  │
          │ port 2–4: your devices (PCs, NAS, cameras, IoT) │
          │ port 5: MIRROR of ports 1–4 ─────────┐          │
          └──────┬───────────────────────────────┼──────────┘
                 │ LAN NIC 192.168.1.50          │ capture NIC (no IP)
          ┌──────┴───────────────────────────────┴──────┐
          │ security PC                                  │
          │  sensor/      Zeek, Suricata, ics-detector,  │  passive, sends nothing
          │               packet capture                 │
          │  assessment/  console + scanner  :8443 HTTPS │  active, only when you click Scan
          │               canary 192.168.1.250 (decoy)   │
          │               ollama + analyst (no network)  │
          └──────────────────────────────────────────────┘
```

## 1. Prepare the PC

```bash
# Docker
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER && newgrp docker

# Code
sudo mkdir -p /opt/ics && sudo chown $USER /opt/ics
git clone <your repo> /opt/ics && cd /opt/ics

ip -br addr        # note the LAN NIC (has 192.168.1.x) and the capture NIC (no IP)
```

On the router: give the PC a **fixed address** (DHCP reservation), and check
the DHCP pool range so you can pick a canary address **outside** it.

On the switch: mirror the router port (or all ports) to the port the capture
NIC is plugged into. Make sure the capture NIC gets no IP:

```bash
# Netplan: in /etc/netplan/*.yaml give the capture NIC no address
#   enx001122334455: {dhcp4: false, dhcp6: false, optional: true}
sudo netplan apply
sudo ip link set <capture-nic> up promisc on
```

## 2. Passive sensor

```bash
cd /opt/ics/sensor
cp .env.example .env && chmod 600 .env
cp ../config/site.example.toml site.toml
```

In `.env` set `SENSOR_IFACE=<capture-nic>`, `SENSOR_HOME_NET=[192.168.1.0/24]`,
`DASHBOARD_BIND=192.168.1.50` and a different port from the console
(e.g. `DASHBOARD_PORT=8444`), then follow
[DEPLOYMENT.md → Install the sensor](DEPLOYMENT.md#install-the-sensor)
(directories, password hash, TLS, `docker compose up -d --build`).

The sensor learns your normal traffic for a week (`learn_seconds` in
`site.toml`), then starts flagging anything new.

## 3. Assessment stack (console, scanner, canary, AI)

```bash
cd /opt/ics/assessment
cp .env.example .env && chmod 600 .env       # fill in LAN, IPs, scopes
cp inventory.example.toml inventory.toml     # your known devices
sudo install -d -o 10001 logs/canary          # canary runs as uid 10001
install -d logs/analyst tls
```

**Login.** Generate the password hash and paste it into `CONSOLE_PASSWORD_HASH`:

```bash
docker compose build console
docker compose run --rm --no-deps console python /app/app.py hash-password
```

**HTTPS.** At home a self-signed certificate is fine (your browser will warn
once). At the company use a certificate from the internal CA.

```bash
openssl req -x509 -newkey rsa:3072 -nodes -days 825 \
  -keyout tls/console.key -out tls/console.crt \
  -subj "/CN=ics-console" -addext "subjectAltName=IP:192.168.1.50"
sudo chown 10001 tls/console.key && chmod 600 tls/console.key
```

**AI model.** Download once and pin it:

```bash
docker compose --profile ai-setup run --rm ollama-pull
```

Copy the two `sha256:` values it prints (chat model and `nomic-embed-text`)
into `ANALYST_MODEL_DIGEST` and `ANALYST_EMBED_DIGEST`. The analyst refuses
to run an unpinned or swapped model. Details: [AI_ANALYST.md](AI_ANALYST.md).

**Start:**

```bash
docker compose up -d --build
docker compose ps
```

Open `https://192.168.1.50:8443` from any device on the LAN and log in.

## 4. Check it works for real

1. **Vulnerability database.** In the console, update the CVE database once
   (needs internet). Scans then report real CVEs and mark the ones CISA lists
   as actively exploited.
2. **First scan.** Scan tab → scope `192.168.1.0/24`, ticket e.g. `HOME-0001`,
   tick "I am authorized" → Scan. Review every device it finds and add the
   ones you recognize to `inventory.toml`. Anything left over is unknown.
3. **Canary.** From a phone or laptop (not the security PC: macvlan blocks
   that), open `http://192.168.1.250` or run `nc -vz 192.168.1.250 502`.
   A CRITICAL alert appears within seconds. Your own scan also trips it.
4. **Sensor.** `docker compose -f ../sensor/docker-compose.yml logs ics-detector`
   shows the capture NIC; `ls ../sensor/logs/zeek` shows `conn.log` growing.
   If it is empty, the switch mirror is not set up.
5. **AI triage.** After the canary alert, the console's AI triage panel shows
   a suggestion within a minute or two (CPU) next to the original alert.

## Your home network is not an OT network

A home network has no PLCs, so the Modbus rules stay quiet. Zeek, Suricata,
the canary and the scanner all work as they would at the company. To
exercise the industrial detection on real equipment, add a Raspberry Pi
running OpenPLC (a real Modbus/TCP controller) to the network, list it in
`site.toml` and `inventory.toml`, and point an HMI or Modbus client at it.

## Moving to the company

What changes when this is approved:

| Home pilot | Company |
| --- | --- |
| One PC runs everything | Sensor on its own host at the OT switch; console + AI on an assessment host in the security network |
| Switch mirror port | SPAN port or passive TAP on the OT switch, set up by the network team |
| Self-signed certificate | Certificate from the internal CA |
| You own the network | Signed scan authorization + change ticket for every scan, run in a maintenance window, `gentle` mode on |
| Alerts read from a local folder | Alerts shipped from the sensor to the assessment host (syslog/Wazuh, or a read-only share of `sensor/logs/ics`), pointed to by `SENSOR_LOG_DIR` |
| Home LAN in `SCAN_ALLOWED_SCOPES` | Only the approved segments |

Bring to the approval meeting: this page, [DEPLOYMENT.md](DEPLOYMENT.md)
(hardening and compliance mapping), [AI_ANALYST.md](AI_ANALYST.md) (what the
AI can and cannot do), and the results of the home pilot.
