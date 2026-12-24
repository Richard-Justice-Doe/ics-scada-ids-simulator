"""
Site memory: what the analyst has learned about this network, kept on this machine.

The model is not retrained. Instead every review is given what is already known
about the site, so its advice gets more specific the longer it runs:

  * progress   what changed since the previous scan of the same devices:
               problems fixed, new problems, new and missing devices;
  * notes      facts the site's engineers wrote down ("192.168.100.1 is the ISP
               router, managed by the ISP", "PLC-2 is replaced in March");
  * feedback   how engineers rated earlier advice (helpful / not right, with a
               note), so advice marked wrong is not repeated.

Notes and feedback are stored by shared/site_memory.py (written from the console).
"""
from __future__ import annotations

try:  # the analyst image and the tests put shared/ on sys.path
    from fix_status import fix_status
    from site_memory import SiteMemory
except ImportError:  # pragma: no cover - repo-root imports
    from shared.fix_status import fix_status
    from shared.site_memory import SiteMemory

__all__ = ["SiteMemory", "compare_scans", "finding_key", "fix_knowledge", "previous_scan", "site_knowledge"]

MAX_NOTES = 30
MAX_FEEDBACK = 20
MAX_LISTED_CHANGES = 15
MAX_FIXES = 15


def finding_key(f: dict) -> str:
    return f"{f.get('host')}|{f.get('port')}|{f.get('title')}"


def _hosts(scan: dict) -> set:
    return {d.get("ip") for d in scan["devices"] if isinstance(d, dict) and d.get("ip")}


def previous_scan(scans: list[dict], current: dict) -> dict | None:
    """The newest finished scan of the same kind (scan / capture), older than `current`, that covered the
    same scope or any of the same devices."""
    cur_id = current["meta"].get("id", "")
    cur_kind = current["meta"].get("kind", "scan")
    cur_hosts = _hosts(current)
    for scan in scans:  # newest first
        if scan["meta"].get("id", "") >= cur_id:
            continue
        if scan["meta"].get("kind", "scan") != cur_kind:
            continue  # a capture sees only what was active: comparing it with a scan would invent "fixes"
        if scan["meta"].get("scope") == current["meta"].get("scope") or _hosts(scan) & cur_hosts:
            return scan
    return None


def compare_scans(current: dict, previous: dict | None) -> dict | None:
    """Fixed / new / still-open problems (above INFO) on devices both scans covered."""
    if previous is None:
        return None
    cur_hosts, prev_hosts = _hosts(current), _hosts(previous)
    both = cur_hosts & prev_hosts

    def problems(scan):
        return {finding_key(f): f for f in scan["findings"]
                if f.get("severity") not in (None, "INFO") and f.get("host") in both}

    def brief(f):
        return {"host": f.get("host"), "port": f.get("port"), "title": f.get("title"), "severity": f.get("severity")}

    now, before = problems(current), problems(previous)
    # Device changes only mean something when both scans covered the same addresses.
    same_scope = current["meta"].get("scope") == previous["meta"].get("scope")
    return {
        "compared_with": previous["meta"].get("id"),
        "compared_finished": previous["meta"].get("finished"),
        "fixed": [brief(f) for k, f in before.items() if k not in now][:MAX_LISTED_CHANGES],
        "new": [brief(f) for k, f in now.items() if k not in before][:MAX_LISTED_CHANGES],
        "fixed_count": sum(k not in now for k in before),
        "new_count": sum(k not in before for k in now),
        "still_open": sum(k in before for k in now),
        "new_devices": sorted(cur_hosts - prev_hosts) if same_scope else [],
        "missing_devices": sorted(prev_hosts - cur_hosts) if same_scope else [],
    }


def fix_knowledge(memory: SiteMemory | None, scans: list[dict] | None) -> dict:
    """What fix tracking taught about this site: verified fixes, fixes that did not work, accepted risks."""
    if memory is None:
        return {}
    entries = fix_status(memory.fix_marks(), scans or [])

    def line(e):
        return f"{e['host']}" + (f":{e['port']}" if e.get("port") is not None else "") + f" {e['title']}"

    out: dict = {}
    verified = [line(e) for e in entries if e["state"] == "verified"][:MAX_FIXES]
    failed = [line(e) + (f" (engineer said: {e['note']})" if e.get("note") else "")
              for e in entries if e["state"] == "not_fixed"][:MAX_FIXES]
    accepted = [line(e) + f" (reason: {e.get('note')})" for e in entries if e["state"] == "accepted"][:MAX_FIXES]
    if verified:
        out["fixes_verified"] = verified
    if failed:
        out["fixes_that_did_not_work"] = failed
    if accepted:
        out["accepted_risks"] = accepted
    return out


def site_knowledge(memory: SiteMemory | None, progress: dict | None, devices: list[dict],
                   scans: list[dict] | None = None) -> dict:
    """The compact context handed to the model with each review."""
    known: dict = {}
    if memory is not None:
        notes = memory.notes()[:MAX_NOTES]
        if notes:
            known["operator_notes"] = [(f"{n['ip']}: " if n.get("ip") else "") + n["text"] for n in notes]
        fb = memory.feedback()[:MAX_FEEDBACK]
        wrong = [f["title"] + (f" (engineer: {f['note']})" if f.get("note") else "")
                 for f in fb if f.get("verdict") == "wrong"]
        helpful = [f["title"] for f in fb if f.get("verdict") == "helpful"]
        if wrong:
            known["advice_marked_wrong"] = wrong
        if helpful:
            known["advice_marked_helpful"] = helpful
    known.update(fix_knowledge(memory, scans))
    if progress:
        known["since_last_scan"] = {k: progress[k] for k in
                                    ("fixed_count", "new_count", "still_open", "new_devices", "missing_devices")}
    roles: dict[str, int] = {}
    for d in devices:
        kind = d.get("type") or "unidentified"
        roles[kind] = roles.get(kind, 0) + 1
    if roles:
        known["device_types"] = roles
    return known
