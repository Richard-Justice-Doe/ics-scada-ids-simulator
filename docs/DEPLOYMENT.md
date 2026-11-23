# Deploying on a real OT network

For the engineer installing the sensor at a site. This assumes familiarity
with Docker, switch SPAN configuration and the site's network layout.

## Architecture

```
          IT network                       |  OT network (e.g. 10.20.30.0/24)
                                           |
  SIEM / Wazuh  <---- mgmt NIC ----.       |    HMI      ENG       PLCs
  SOC analysts  <-- dashboard ---. |       |     |         |         |
                                 | |       |  ---+---------+---------+--- OT switch
                          +------+-+-----+ |                  | SPAN / TAP
                          | sensor host  |<-------------------+  (capture NIC, no IP)
                          |  Zeek        | |
                          |  Suricata    | |   canary (unused OT IP, e.g. 10.20.30.250)
                          |  ics-detector| |
                          |  pcap ring   | |
                          +--------------+ |
```

- **Capture NIC**: connected to a SPAN port or passive TAP. **No IP address**
  and no default route. The sensor can then never send onto the OT network.
- **Management NIC**: on the security / management network only (dashboard,
  SIEM, updates).
- **Canary**: one or more small hosts (a VM or Raspberry Pi class device) on
  unused OT addresses, running `honeypot/`. Alerts go to the SIEM via syslog or webhook.

## Install the sensor

```bash
sudo mkdir -p /opt/ics-sensor && cd /opt/ics-sensor
# copy this repository here, then:
cd sensor
cp .env.example .env                  # interface, networks, writers, dashboard
cp ../config/site.example.toml site.toml   # assets, ranges, maintenance windows
# Directories written by non-root containers (eve-bridge runs as uid 10001):
sudo install -d -o 10001 logs/ics
sudo install -d logs/suricata logs/zeek captures tls
# Dashboard password hash -> DASHBOARD_PASSWORD_HASH in .env
docker compose build ics-detector
docker compose run --rm ics-detector python /app/app.py hash-password
# TLS certificate from your internal CA -> tls/dashboard.crt + tls/dashboard.key
docker compose up -d --build
```

Check it is working:

- `docker compose logs ics-detector` shows `baseline mode=learn` and the correct interface.
- `ls logs/zeek` shows `conn.log`, plus `modbus*.log` once Modbus traffic is seen.
- `docker compose logs suricata` shows no rule-load errors for `ics-local.rules`.
- The dashboard opens at `https://<mgmt-ip>:8443` and asks for a login.

## Baseline

`detection.mode = "learn"` with `learn_seconds = 604800` records one week of
normal traffic, then switches to `enforce` automatically and writes
`logs/ics/baseline.json`.

- Learn only in a known-clean period, and cover weekly jobs (backups, reports).
- Restarting the sensor keeps the existing baseline and enforces it immediately.
  It never silently re-learns, because that would absorb whatever traffic happens
  during the restart window.
- Review `baseline.json` before trusting it. Every host in it is "approved".
- After planned changes (new HMI, new PLC), delete the file and re-learn,
  or add the entries by hand.

## Hardening checklist

- [ ] Capture NIC has no IP; the management NIC is firewalled to SOC/SIEM hosts only
- [ ] Dashboard: credentials set, TLS on, bound to the management IP
- [ ] Webhook URL kept in `.env` only (not committed), and `.env` is mode 600
- [ ] NTP configured on the sensor, PLC network devices and HMIs (alert timelines depend on it)
- [ ] Log retention: ship alerts to the SIEM and keep 12+ months there
- [ ] Wazuh agent on the sensor watches `site.toml` and the rules for tampering
- [ ] Sensor OS patched monthly; images rebuilt and base images pinned by digest
- [ ] Suricata rules updated automatically, or weekly by hand on air-gapped sites
- [ ] Off-box backup of `site.toml`, `.env` and `baseline.json`

## Network segmentation (prevents more than any detector)

- [ ] IT and OT separated by a firewall, with an IT/OT DMZ for historians, patch and AV servers
- [ ] No direct internet access from OT; remote access only through a jump host with MFA
- [ ] Port 502 and other ICS ports allowed only from the HMI/engineering hosts that need them
- [ ] Safety systems (SIS) on their own segment
- [ ] Unused switch ports disabled; port security / 802.1X where the switches support it

## Compliance mapping

| Capability in this repo | IEC 62443-3-3 | NIST SP 800-82 | NERC CIP |
| --- | --- | --- | --- |
| Passive monitoring (sensor, Zeek, Suricata) | SR 6.2 Continuous monitoring | Security monitoring | CIP-007 R4 (security event monitoring) |
| Audit log of scans and alerts | SR 2.8 Auditable events | Audit and accountability | CIP-007 R4 |
| Dashboard authentication | SR 1.1 Human user identification and authentication | Access control | CIP-007 R5 |
| Scoped, authorized vulnerability assessment | (supports SR 3.x / risk assessment) | Vulnerability management | CIP-010 R3 (vulnerability assessments) |
| Segmentation checklist | SR 5.1 Network segmentation | Network architecture | CIP-005 (electronic security perimeter) |
| Flood / DoS detection | SR 7.1 Denial of service protection | Availability | n/a |
| IR playbook | (supports SR 6.1 / incident handling) | Incident response | CIP-008 |

This table shows where each control helps. It is not a certification. Have
your compliance team map controls to the exact requirement versions you are audited against.

## Turnkey alternative

If maintaining the Zeek build is a burden, CISA's **Malcolm** packages Zeek
with the ICSNPP parsers, Suricata, Arkime and OpenSearch dashboards. You can
still run this repo's `ics-detector`, canary and scanner alongside it. Point
`DASHBOARD_ALERT_FILES` and Wazuh at their logs as described above.
