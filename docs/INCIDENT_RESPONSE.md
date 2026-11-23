# ICS Incident Response Playbook

For the on-call security analyst and the plant operations lead.
Adapt the names, phone numbers and escalation times to your site before go-live.

## Golden rules for OT

1. **Safety first, then availability, then confidentiality.** Never take an
   action that could make the process unsafe.
2. **Do not power-cycle, isolate, or "clean" a PLC, HMI or safety system
   without the operations lead.** Containment in OT is a joint decision.
3. **Preserve evidence before changing anything.** Packets roll over in the
   ring buffer (default about 24 GB), so copy the relevant `.pcap` files right away.
4. **Write everything down with UTC timestamps** in the incident ticket.

## Roles

| Role | Who | Responsibility |
| --- | --- | --- |
| Security on-call | _name / phone_ | Triage, evidence, coordination |
| Operations lead | _name / phone_ | Process safety, approves any OT change |
| OT engineer | _name / phone_ | PLC logic and configuration verification |
| Management / legal | _name / phone_ | Regulatory reporting (e.g. NERC CIP-008), external comms |

## First 15 minutes (any HIGH or CRITICAL alert)

1. Acknowledge the alert in the dashboard or SIEM, and open an incident ticket.
2. Identify the **source**: is it in the asset inventory? Who owns it? Is
   there an approved change or maintenance window right now?
3. Call the operations lead and ask if anyone is working on that system right now.
4. Preserve evidence:
   - copy `sensor/captures/ics.pcap*` files covering the alert time;
   - export the related lines from `alerts.jsonl`, `eve.json` and the Zeek logs.
5. Decide: **false positive / approved work** (document it and tune) or **incident** (continue below).

## Per alert type

| Alert | Likely meaning | Immediate checks | Containment options (with ops approval) |
| --- | --- | --- | --- |
| `HONEYPOT_TOUCH` | Scanner, worm, or intruder exploring | Is the source a known vulnerability scanner with a ticket? If not, treat as an intrusion | Block the source at the OT firewall; hunt on the source host |
| `UNAUTHORIZED_WRITE` / `OUT_OF_RANGE` | Process manipulation or a misconfigured client | Compare current PLC values with the HMI and with physical readings | Block the source; have the OT engineer verify the setpoints |
| `ENGINEERING_COMMAND` (CRITICAL) | PLC stop/start or logic download from a non-engineering host | Is the PLC still in RUN? Is the program checksum unchanged? | Block the source; compare the running logic with the known-good backup |
| `ENGINEERING_COMMAND` (HIGH) | Logic change from the engineering station outside the window | Confirm with the OT engineer and the change ticket | Verify the logic against the backup |
| `DEVICE_RESTART` / `FORCE_LISTEN_ONLY` | Denial of service against a device | Is the device answering the HMI? | Block the source; the restart may require ops action on site |
| `FLOOD` | DoS or a misbehaving client | Is HMI polling still succeeding? | Rate-limit or block the source |
| `RECON_SCAN` / `RECON_DEVICE_ID` / `NEW_DEVICE` | Discovery activity, or a new unmanaged device | Inventory lookup; switch port and MAC lookup | Disable the switch port if the device is rogue |
| `SURICATA` (ET rules) | Known malware or exploit traffic | Read the signature and check the source host | Isolate the IT-side host; block at the firewall |

## Eradication and recovery

- Restore PLC logic **only from a verified offline backup** and verify the checksum.
- Rebuild compromised Windows hosts from a known-good image. Rotate credentials
  used on them, including shared HMI and engineering accounts.
- Re-run baseline learning only after the environment is confirmed clean.
  Otherwise the attacker's traffic becomes "normal".

## After the incident

- Within 5 working days: a lessons-learned review covering the timeline, what
  detected the attack, what was missed, and which rules or thresholds to tune.
- File regulatory reports where they apply (for example NERC CIP-008 for
  reportable cyber security incidents at electric utilities).
- Test this playbook in a tabletop exercise at least once a year, using the
  Docker lab's `attacker` profile to generate realistic alerts.
