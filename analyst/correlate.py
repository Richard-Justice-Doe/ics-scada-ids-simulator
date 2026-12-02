"""
Alert correlation: group related alerts into incidents. No LLM involved.

Alerts with the same source and target belong to one incident while the gap
between consecutive alerts stays within the correlation window (default 30 s).
A longer silence starts a new incident. Incident ids are derived from the
pair and the first alert's timestamp, so re-running over the same log always
gives the same ids.
"""
from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Alert types that always mean "act now", whatever the AI says.
CRITICAL_TYPES = frozenset({"HONEYPOT_TOUCH", "DEVICE_RESTART", "FORCE_LISTEN_ONLY", "ENGINEERING_COMMAND"})

# Status messages, not attacks: never part of an incident.
IGNORED_TYPES = frozenset({"BASELINE_LEARNED"})


def parse_ts(value) -> float | None:
    """ISO-8601 timestamp (as written by shared/alerts.py) -> epoch seconds."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def alert_ref(alert: dict) -> str:
    """Key that links an original alert to its incident (the console uses the same one)."""
    return "|".join("" if alert.get(k) is None else str(alert.get(k)) for k in ("timestamp", "alert_type", "source_ip", "dest_ip"))


def max_severity(severities) -> str:
    known = [s for s in severities if s in SEVERITY_RANK]
    return min(known, key=SEVERITY_RANK.__getitem__) if known else "INFO"


@dataclass
class Incident:
    id: str
    source_ip: str
    dest_ip: str
    start: float
    end: float
    alerts: list[dict] = field(default_factory=list)

    @property
    def alert_types(self) -> dict[str, int]:
        return dict(Counter(str(a.get("alert_type", "UNKNOWN")) for a in self.alerts))

    @property
    def rule_severity(self) -> str:
        """Highest severity the rule engine gave any alert in the incident."""
        return max_severity(a.get("severity") for a in self.alerts)

    @property
    def critical(self) -> bool:
        return self.rule_severity == "CRITICAL" or any(t in CRITICAL_TYPES for t in self.alert_types)

    @property
    def attack_ids(self) -> list[str]:
        ids = {a["attack"].get("id") for a in self.alerts if isinstance(a.get("attack"), dict)}
        return sorted(i for i in ids if isinstance(i, str) and i)

    def summary(self) -> dict:
        """The incident as stored in enriched.jsonl (references, not copies, of the alerts)."""
        return {
            "id": self.id,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "start": _iso(self.start),
            "end": _iso(self.end),
            "alert_count": len(self.alerts),
            "alert_types": self.alert_types,
            "rule_severity": self.rule_severity,
            "critical": self.critical,
            "attack_ids": self.attack_ids,
            "alert_refs": [alert_ref(a) for a in self.alerts],
        }


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def incident_id(source_ip: str, dest_ip: str, first_ts: float) -> str:
    digest = hashlib.sha256(f"{source_ip}|{dest_ip}|{first_ts:.3f}".encode()).hexdigest()
    return f"INC-{digest[:12]}"


def correlate(alerts, window: float = 30.0) -> list[Incident]:
    """Group alerts into incidents. Returns incidents oldest first.

    Alerts without a parsable timestamp, status messages and the analyst's own
    ML alerts (source == "ml", so the AI never triages its own output) are skipped.
    """
    if window <= 0:
        raise ValueError("correlation window must be positive")
    timed = []
    for alert in alerts:
        if not isinstance(alert, dict) or alert.get("alert_type") in IGNORED_TYPES or alert.get("source") == "ml":
            continue
        ts = parse_ts(alert.get("timestamp"))
        if ts is not None:
            timed.append((ts, alert))
    timed.sort(key=lambda pair: pair[0])

    open_by_pair: dict[tuple[str, str], Incident] = {}
    incidents: list[Incident] = []
    for ts, alert in timed:
        pair = (str(alert.get("source_ip", "")), str(alert.get("dest_ip", "")))
        current = open_by_pair.get(pair)
        if current is None or ts - current.end > window:
            current = Incident(incident_id(*pair, ts), pair[0], pair[1], ts, ts)
            open_by_pair[pair] = current
            incidents.append(current)
        current.alerts.append(alert)
        current.end = ts
    return incidents


def is_closed(incident: Incident, now: float, window: float) -> bool:
    """True once no further alert can join the incident."""
    return now - incident.end > window
