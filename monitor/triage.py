"""
Console side of the AI analyst: read logs/analyst/enriched.jsonl (read-only)
and attach each AI suggestion to the original alerts it refers to.

The console does not trust the analyst's file: it recomputes the priority
floor from the ORIGINAL alerts and never lets an AI priority be less urgent
than the rule engine's severity. Incidents with a critical alert type are
always shown as priority 1. If the file is missing or unreadable, the console
simply shows no AI panel; alerts are unaffected.
"""
from __future__ import annotations

import json
import os

AI_LABEL = "AI suggestion — verify before acting"
# Keep in step with analyst/correlate.py and analyst/guardrails.py (a test checks this).
CRITICAL_TYPES = frozenset({"HONEYPOT_TOUCH", "DEVICE_RESTART", "FORCE_LISTEN_ONLY", "ENGINEERING_COMMAND"})
SEVERITY_FLOOR = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "INFO": 5}
MAX_READ_BYTES = 8 * 1024 * 1024
MAX_INCIDENTS = 5000

_TRIAGE_FIELDS = ("summary", "likely_attack_chain", "false_positive_likelihood", "attack_ids",
                  "recommended_steps", "cited_cves", "confidence")


def alert_ref(alert: dict) -> str:
    return "|".join("" if alert.get(k) is None else str(alert.get(k)) for k in ("timestamp", "alert_type", "source_ip", "dest_ip"))


def priority_floor(severities, types) -> int:
    if any(t in CRITICAL_TYPES for t in types):
        return 1
    return min((SEVERITY_FLOOR.get(s, 3) for s in severities), default=3)


def _tail_records(path: str, max_bytes: int = MAX_READ_BYTES) -> list[dict]:
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as handle:
            if size > max_bytes:
                handle.seek(size - max_bytes)
                handle.readline()  # skip the partial first line
            data = handle.read()
    except OSError:
        return []
    out = []
    for line in data.decode("utf-8", "replace").splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            out.append(record)
    return out


def _clean_list(value, limit=20) -> list[str]:
    return [str(v)[:500] for v in value[:limit]] if isinstance(value, list) else []


def _num(value):
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 1 else None


def _incident_view(record: dict, originals: list[dict]) -> dict:
    inc = record.get("incident") if isinstance(record.get("incident"), dict) else {}
    if originals:
        floor = priority_floor([a.get("severity") for a in originals], [a.get("alert_type") for a in originals])
    else:  # alerts rotated away: fall back to what the analyst recorded about them
        floor = priority_floor([inc.get("rule_severity")], list((inc.get("alert_types") or {}).keys()))
    ai_priority = record.get("priority")
    valid = isinstance(ai_priority, int) and not isinstance(ai_priority, bool) and 1 <= ai_priority <= 5
    priority = min(ai_priority, floor) if valid else floor
    triage = record.get("triage") if isinstance(record.get("triage"), dict) else None
    view_triage = None
    if record.get("status") == "ok" and triage:
        view_triage = {
            "summary": str(triage.get("summary", ""))[:1200],
            "likely_attack_chain": str(triage.get("likely_attack_chain", ""))[:1200],
            "false_positive_likelihood": _num(triage.get("false_positive_likelihood")),
            "confidence": _num(triage.get("confidence")),
            "attack_ids": _clean_list(triage.get("attack_ids")),
            "recommended_steps": _clean_list(triage.get("recommended_steps")),
            "cited_cves": _clean_list(triage.get("cited_cves")),
        }
    guard = record.get("guardrails") if isinstance(record.get("guardrails"), dict) else {}
    return {
        "id": str(record.get("incident_id", "")),
        "status": "ok" if view_triage else "ai_unavailable",
        "reason": str(record.get("reason", ""))[:300],
        "label": AI_LABEL,
        "priority": priority,
        "priority_floor": floor,
        "ai_priority": ai_priority if valid and view_triage else None,
        "critical": floor == 1,
        "generated": str(record.get("generated", "")),
        "model": str(record.get("model", ""))[:100],
        "alert_count": inc.get("alert_count") if isinstance(inc.get("alert_count"), int) else None,
        "start": str(inc.get("start", "")),
        "end": str(inc.get("end", "")),
        "dropped_cves": _clean_list(guard.get("dropped_cves")),
        "triage": view_triage,
    }


def load_triage(path: str | None, alerts: list[dict]) -> dict:
    """{available, incidents: {id: view}, refs: {alert_ref: incident id}, scans: {scan id: record}}."""
    if not path:
        return {"available": False, "incidents": {}, "refs": {}, "scans": {}}
    latest_incident: dict[str, dict] = {}
    latest_scan: dict[str, dict] = {}
    for record in _tail_records(path):
        if record.get("kind") == "incident_triage" and record.get("incident_id"):
            latest_incident[str(record["incident_id"])] = record
        elif record.get("kind") == "scan_triage" and record.get("scan_id"):
            latest_scan[str(record["scan_id"])] = record
    by_ref = {}
    for alert in alerts:
        by_ref.setdefault(alert_ref(alert), []).append(alert)
    incidents, refs = {}, {}
    for inc_id, record in list(latest_incident.items())[-MAX_INCIDENTS:]:
        inc = record.get("incident") if isinstance(record.get("incident"), dict) else {}
        alert_refs = [r for r in inc.get("alert_refs", []) if isinstance(r, str)]
        originals = [a for r in alert_refs for a in by_ref.get(r, [])]
        incidents[inc_id] = _incident_view(record, originals)
        for r in alert_refs:
            refs[r] = inc_id
    return {"available": os.path.exists(path), "incidents": incidents, "refs": refs,
            "scans": {k: v for k, v in latest_scan.items()}}
