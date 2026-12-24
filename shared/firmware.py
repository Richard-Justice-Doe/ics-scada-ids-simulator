"""
Firmware tracking for controllers, from what scans actually read.

A firmware's release date is not something the device reports, so this does not
guess an "age". It tracks what is known:
  * the version each device runs now (Modbus Read Device Identification, or the
    product/version a service reports), and since when the scans have seen it;
  * firmware changes between scans: a controller whose firmware changed when no
    maintenance was planned is worth asking about (it is also how tampering looks);
  * optionally, the site's approved / latest version per model, listed in site.toml:

        [[firmware]]
        model = "BMX P34 2020"       # matched against the controller's model / product code
        latest = "3.20"              # the version the site should be on
        vendor = "Schneider Electric"  # optional

    Devices on an older version than `latest` are marked "behind".
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    tomllib = None


def device_firmware(record: dict) -> dict | None:
    """{"version", "model", "vendor", "source"} from one scan's device record, or None."""
    identity = record.get("ics_identity") or {}
    version = identity.get("MajorMinorRevision")
    if version:
        return {"version": str(version), "source": "controller identity",
                "model": identity.get("ModelName") or identity.get("ProductCode") or identity.get("ProductName"),
                "vendor": identity.get("VendorName")}
    return None


def _key(version: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", version or ""))


def is_behind(version: str, latest: str) -> bool | None:
    """True/False when both versions have numbers to compare, None when they cannot be compared."""
    a, b = _key(version), _key(latest)
    if not a or not b:
        return None
    return a < b


def load_targets(path: str | None) -> list[dict]:
    if not path or tomllib is None:
        return []
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except (OSError, ValueError):
        return []
    out = []
    for item in data.get("firmware", []):
        if isinstance(item, dict) and item.get("model") and item.get("latest"):
            out.append({"model": str(item["model"]), "latest": str(item["latest"]),
                        "vendor": str(item.get("vendor") or "")})
    return out


def history(scans: list[dict]) -> dict[str, dict]:
    """Per device: current firmware, since when it is seen, and the last change. `scans`: newest first."""
    out: dict[str, dict] = {}
    for scan in reversed(scans):  # oldest first
        meta = scan.get("meta") or {}
        if meta.get("kind", "scan") != "scan":
            continue
        when = meta.get("finished")
        for record in scan.get("devices") or []:
            fw = device_firmware(record) if isinstance(record, dict) else None
            if not fw:
                continue
            ip = record.get("ip")
            prev = out.get(ip)
            if prev is None:
                out[ip] = {**fw, "since": when, "changes": []}
            elif prev["version"] != fw["version"]:
                out[ip] = {**fw, "since": when,
                           "changes": prev["changes"][-4:] + [{"from": prev["version"], "to": fw["version"], "at": when}]}
            else:
                prev["last_seen"] = when
    return out


def annotate(devices: list[dict], scans: list[dict], targets: list[dict] | None = None,
             now: datetime | None = None) -> list[dict]:
    """Add d["firmware"] to devices that have known firmware."""
    now = now or datetime.now(timezone.utc)
    hist = history(scans)
    for d in devices:
        fw = hist.get(d.get("ip"))
        if not fw:
            continue
        info = {"version": fw["version"], "model": fw.get("model"), "vendor": fw.get("vendor"),
                "source": fw["source"], "since": fw["since"], "changes": fw["changes"]}
        try:
            since = datetime.strptime(fw["since"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            info["unchanged_days"] = max(0, (now - since).days)
        except (TypeError, ValueError):
            pass
        for t in targets or []:
            model = (fw.get("model") or "").lower()
            if t["model"].lower() in model and (not t["vendor"] or t["vendor"].lower() in (fw.get("vendor") or "").lower()):
                info["latest"] = t["latest"]
                info["behind"] = is_behind(fw["version"], t["latest"])
                break
        d["firmware"] = info
    return devices


def changes_between(old: dict, new: dict) -> list[dict]:
    """Firmware changes between two scans' device maps ({ip: record})."""
    out = []
    for ip in sorted(set(old) & set(new)):
        a, b = device_firmware(old[ip]), device_firmware(new[ip])
        if a and b and a["version"] != b["version"]:
            out.append({"ip": ip, "from": a["version"], "to": b["version"], "model": b.get("model")})
    return out
