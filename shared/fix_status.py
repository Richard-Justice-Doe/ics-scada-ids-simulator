"""
Fix tracking: check the "fixed" marks engineers put on scan findings against later scans.

A mark is only trusted once a later active scan has looked again:
  * verified   a scan finished after the mark covered the device, checked that port,
               and the finding was gone;
  * not_fixed  a later scan still found it (the fix did not work, or was not done);
  * pending    no scan has looked at that device and port since the mark;
  * accepted   an engineer accepted the risk, with a reason. Not checked, not nagged about.

Traffic captures are never used: a capture only shows what happened to be active,
so a missing finding there proves nothing.
"""
from __future__ import annotations


def _ports_checked(meta: dict) -> set[int] | None:
    """Ports a scan checked, or None for "every port" / unknown (then any port counts as checked)."""
    profile = meta.get("profile") or "standard"
    target = meta.get("target") or "all"
    if profile == "all":
        return None
    try:
        from scanner.discover import PROFILES
        from scanner.targets import TARGETS, ports_for
    except ImportError:  # pragma: no cover - the console and analyst both have the repo on the path
        return None
    if profile not in PROFILES or target not in TARGETS:
        return None
    return set(ports_for(target, PROFILES[profile], profile))


def _covers(scan: dict, host: str, port) -> bool:
    hosts = {d.get("ip") for d in scan.get("devices") or [] if isinstance(d, dict)}
    if host not in hosts:
        return False
    if port is None:
        return True
    checked = _ports_checked(scan.get("meta") or {})
    return checked is None or int(port) in checked


def fix_status(marks: dict[str, dict], scans: list[dict]) -> list[dict]:
    """One entry per mark, newest mark first. `scans`: finished scans, newest first
    ({"meta", "devices", "findings"}, as shared.device_inventory.finished_scans returns)."""
    active = [s for s in scans if (s.get("meta") or {}).get("kind", "scan") == "scan"]
    keys_by_scan = {id(s): {f"{f.get('host')}|{f.get('port')}|{f.get('title')}" for f in s.get("findings") or []}
                    for s in active}
    out = []
    for key, mark in marks.items():
        entry = {k: mark.get(k) for k in ("key", "host", "port", "title", "severity", "status", "note",
                                          "author", "created", "scan_id")}
        entry.update(state="accepted" if mark.get("status") == "accepted" else "pending",
                     checked_by=None, checked_at=None)
        if mark.get("status") == "fixed":
            for scan in active:  # newest first: the latest look decides
                meta = scan.get("meta") or {}
                if (meta.get("finished") or "") <= (mark.get("created") or ""):
                    break  # older than the mark: cannot confirm it
                if not _covers(scan, mark.get("host"), mark.get("port")):
                    continue
                entry["state"] = "not_fixed" if key in keys_by_scan[id(scan)] else "verified"
                entry["checked_by"], entry["checked_at"] = meta.get("id"), meta.get("finished")
                break
        out.append(entry)
    out.sort(key=lambda e: e.get("created") or "", reverse=True)
    return out


def summary(entries: list[dict]) -> dict:
    counts = {"pending": 0, "verified": 0, "not_fixed": 0, "accepted": 0}
    for e in entries:
        counts[e["state"]] = counts.get(e["state"], 0) + 1
    return counts
