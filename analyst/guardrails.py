"""
Rules applied to every model answer before it is written.

* Priority (1 = act now ... 5 = for the record) can only be raised by the AI,
  never lowered below what the rule engine's severity implies. Incidents with
  a CRITICAL alert type are always priority 1.
* cited_cves must exist in the local CVE cache; others are dropped and logged.
* attack_ids must look like ATT&CK for ICS ids.
* The AI never sees or writes the original alerts: the enriched record only
  references them, and the console shows the originals unchanged.
"""
from __future__ import annotations

import json
import logging
import os

from analyst.correlate import CRITICAL_TYPES, SEVERITY_RANK

log = logging.getLogger("analyst.guardrails")

# Rule severity -> least urgent priority the AI may give.
SEVERITY_FLOOR = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "INFO": 5}


def priority_floor(rule_severity: str, alert_types) -> int:
    if any(t in CRITICAL_TYPES for t in alert_types):
        return 1
    return SEVERITY_FLOOR.get(rule_severity, 3)


def clamp_priority(ai_priority, floor: int) -> tuple[int, bool]:
    """(final priority, clamped?). Lower number = more urgent; the AI may only go lower."""
    if not isinstance(ai_priority, int) or isinstance(ai_priority, bool) or not 1 <= ai_priority <= 5:
        return floor, True
    return (floor, True) if ai_priority > floor else (ai_priority, False)


class CveCache:
    """The set of CVE ids in the local cache (reloaded when the file changes)."""

    def __init__(self, path: str):
        self.path = path
        self._mtime = None
        self.ids: set[str] = set()
        self.kev: set[str] = set()
        self.records: dict[str, dict] = {}

    def refresh(self) -> "CveCache":
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            self.ids, self.kev, self.records, self._mtime = set(), set(), {}, None
            return self
        if mtime != self._mtime:
            try:
                with open(self.path, encoding="utf-8") as handle:
                    data = json.load(handle)
            except (OSError, json.JSONDecodeError) as exc:
                log.warning("Cannot read CVE cache %s: %s", self.path, exc)
                return self
            self.records = {c["id"]: c for c in data.get("cves", []) if isinstance(c, dict) and c.get("id")}
            self.ids = set(self.records)
            self.kev = set(data.get("kev", {}))
            self._mtime = mtime
        return self


def filter_cves(cited, known: set[str], *, context: str = "") -> tuple[list[str], list[str]]:
    """(kept, dropped). Every dropped id is logged: it was invented or is not in the cache."""
    kept, dropped = [], []
    for cve in dict.fromkeys(cited or []):
        (kept if cve in known else dropped).append(cve)
    for cve in dropped:
        log.warning("Dropped cited CVE %s not in local CVE cache%s", cve, f" ({context})" if context else "")
    return kept, dropped


def apply_incident(answer: dict, incident: dict, known_cves: set[str]) -> tuple[dict, dict]:
    """Validated model answer + incident summary -> (final triage, guardrail report)."""
    floor = priority_floor(incident.get("rule_severity", ""), incident.get("alert_types", {}))
    final_priority, clamped = clamp_priority(answer.get("priority"), floor)
    kept, dropped = filter_cves(answer.get("cited_cves", []), known_cves, context=incident.get("id", ""))
    triage = {**answer, "priority": final_priority, "cited_cves": kept}
    report = {
        "priority_floor": floor,
        "ai_priority": answer.get("priority"),
        "priority_clamped": clamped,
        "dropped_cves": dropped,
    }
    return triage, report


def ordered_by_rule(rows: list[dict]) -> list[dict]:
    """Stable sort that keeps every CRITICAL row ahead of the rest."""
    return sorted(rows, key=lambda r: 0 if r.get("severity") == "CRITICAL" else 1)


__all__ = ["CRITICAL_TYPES", "SEVERITY_RANK", "priority_floor", "clamp_priority", "CveCache",
           "filter_cves", "apply_incident", "ordered_by_rule"]
