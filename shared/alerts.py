"""
Structured alert records and the sink every sensor writes through.

One record format for the Modbus detector, the honeypot canary and the
Suricata bridge, so the dashboard, report generator, Wazuh and any SIEM see
consistent fields. Every alert can carry a MITRE ATT&CK for ICS technique.
"""
from __future__ import annotations

import json
import os
import socket
import threading
from collections import deque
from datetime import datetime, timezone

PRODUCT = "ics-ids"

# MITRE ATT&CK for ICS techniques referenced by the detection rules.
TECHNIQUES = {
    "T0814": "Denial of Service",
    "T0816": "Device Restart/Shutdown",
    "T0836": "Modify Parameter",
    "T0843": "Program Download",
    "T0845": "Program Upload",
    "T0846": "Remote System Discovery",
    "T0855": "Unauthorized Command Message",
    "T0858": "Change Operating Mode",
    "T0888": "Remote System Information Discovery",
}

_CORE_FIELDS = {
    "timestamp", "product", "sensor", "alert_type", "severity",
    "source_ip", "dest_ip", "asset", "details", "attack",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class AlertSink:
    """Append alerts to JSONL, echo to console, and hand them to a notifier."""

    def __init__(self, path: str, notifier=None, *, console: bool = True, sensor: str | None = None):
        self.path = path
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self.notifier = notifier
        self.console = console
        self.sensor = sensor or os.environ.get("SENSOR_NAME") or socket.gethostname()
        self.recent: deque[dict] = deque(maxlen=1000)
        self._lock = threading.Lock()

    def emit(
        self,
        alert_type: str,
        severity: str,
        source_ip: str,
        dest_ip: str,
        details: str,
        *,
        technique: str | None = None,
        asset: str | None = None,
        extra: dict | None = None,
    ) -> dict:
        record = {
            "timestamp": utc_now(),
            "product": PRODUCT,
            "sensor": self.sensor,
            "alert_type": alert_type,
            "severity": severity,
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "asset": asset or dest_ip,
            "details": details,
        }
        if technique:
            record["attack"] = {
                "id": technique,
                "name": TECHNIQUES.get(technique, ""),
                "framework": "MITRE ATT&CK for ICS",
            }
        for key, value in (extra or {}).items():
            if key not in _CORE_FIELDS:
                record[key] = value

        line = json.dumps(record, default=str)
        with self._lock:
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
            self.recent.append(record)

        if self.console:
            technique_line = (
                f"  ATT&CK   : {record['attack']['id']} {record['attack']['name']}\n"
                if technique else ""
            )
            print(
                "\n============================================================\n"
                f"[ICS-IDS ALERT] {record['timestamp']}\n"
                f"  Type     : {alert_type}\n"
                f"  Severity : {severity}\n"
                f"  Source   : {source_ip}\n"
                f"  Target   : {dest_ip} ({record['asset']})\n"
                f"{technique_line}"
                f"  Details  : {details}\n"
                "============================================================",
                flush=True,
            )
        if self.notifier is not None:
            self.notifier.send(record)
        return record
