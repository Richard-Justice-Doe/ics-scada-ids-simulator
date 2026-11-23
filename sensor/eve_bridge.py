"""
Suricata -> ICS alert pipeline bridge.

Tails Suricata's eve.json and re-emits every alert through the shared
AlertSink, so Suricata detections get the same JSONL format, ATT&CK tags,
webhook/syslog notifications and dashboard as the Modbus sensor and canary.

Starts at the end of eve.json (no replay of old alerts on restart) and
follows log rotation and truncation.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import time
from typing import Iterator

import site_config
from alerts import AlertSink
from notify import Notifier

log = logging.getLogger("ics.eve_bridge")

SURICATA_SEVERITY = {1: "HIGH", 2: "MEDIUM", 3: "LOW", 4: "INFO"}

# Fallback for the local ICS rules when Suricata does not log rule metadata.
LOCAL_RULES = {
    1900001: ("CRITICAL", "T0816"),
    1900002: ("CRITICAL", "T0814"),
    1900003: ("CRITICAL", "T0843"),
    1900004: ("HIGH", "T0855"),
    1900005: ("MEDIUM", "T0888"),
    1900006: ("MEDIUM", "T0888"),
    1900007: ("MEDIUM", "T0846"),
    1900010: ("CRITICAL", "T0816"),
    1900011: ("HIGH", "T0816"),
    1900020: ("HIGH", "T0846"),
}


def _first(metadata: dict, key: str) -> str | None:
    values = metadata.get(key) or []
    return str(values[0]) if values else None


def convert(event: dict) -> dict | None:
    """Map one eve.json event to AlertSink.emit() keyword arguments."""
    if event.get("event_type") != "alert":
        return None
    alert = event.get("alert") or {}
    sid = alert.get("signature_id")
    metadata = alert.get("metadata") or {}
    local_sev, local_tech = LOCAL_RULES.get(sid, (None, None))

    severity = (_first(metadata, "ics_severity") or local_sev or
                SURICATA_SEVERITY.get(alert.get("severity"), "MEDIUM")).upper()
    technique = _first(metadata, "mitre_ics") or local_tech
    return {
        "alert_type": "SURICATA",
        "severity": severity,
        "source_ip": event.get("src_ip", ""),
        "dest_ip": event.get("dest_ip", ""),
        "details": (f"{alert.get('signature', 'unknown signature')} "
                    f"(sid {sid}, {event.get('proto', '?')} "
                    f"{event.get('src_port', '?')} -> {event.get('dest_port', '?')})"),
        "technique": technique,
        "extra": {
            "signature_id": sid,
            "category": alert.get("category"),
            "app_proto": event.get("app_proto"),
            "flow_id": event.get("flow_id"),
            "sensor_timestamp": event.get("timestamp"),
        },
    }


def follow(path: str, *, poll: float = 1.0, start_at_end: bool = True,
           sleep=time.sleep) -> Iterator[str]:
    """Yield complete lines appended to path, surviving rotation/truncation."""
    handle = None
    inode = None
    partial = ""
    first_open = True
    while True:
        if handle is None:
            try:
                handle = open(path, encoding="utf-8", errors="replace")
            except FileNotFoundError:
                sleep(poll)
                continue
            inode = os.fstat(handle.fileno()).st_ino
            if first_open and start_at_end:
                handle.seek(0, os.SEEK_END)
            first_open = False
            partial = ""

        line = handle.readline()
        if line:
            partial += line
            if partial.endswith("\n"):
                yield partial.rstrip("\n")
                partial = ""
            continue

        try:
            stat = os.stat(path)
            rotated = stat.st_ino != inode or stat.st_size < handle.tell()
        except FileNotFoundError:
            rotated = True
        if rotated:
            handle.close()
            handle = None
            continue
        sleep(poll)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                        stream=sys.stdout)
    cfg = site_config.load()
    eve = os.environ.get("EVE_PATH", "/var/log/suricata/eve.json")
    sink = AlertSink(os.environ.get("BRIDGE_ALERT_LOG", "/var/log/ics/suricata-alerts.jsonl"),
                     Notifier(cfg.notify), sensor=os.environ.get("SENSOR_NAME"))
    log.info("Forwarding Suricata alerts from %s to %s", eve, sink.path)
    for line in follow(eve):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        mapped = convert(event)
        if mapped:
            sink.emit(**mapped)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
