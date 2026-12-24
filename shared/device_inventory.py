"""
One device list for the whole network, merged from everything that knows about devices.

Sources (each optional):
  * sensor    the passive sensor's learned baseline (devices + who talks to whom)
              and its alerts: devices seen on the wire, without sending a packet
  * scan      the latest finished scan that covered the device: open services,
              software versions, Modbus identity, MAC/vendor, and its findings
  * inventory the site's asset list ([[assets]] in site.toml): the device's
              official name. Seen devices that are missing from it are "unknown".

Pure functions over files, shared by the console (Devices tab) and the analyst
(AI network review). Missing or unreadable files are skipped, never fatal.
"""
from __future__ import annotations

import ipaddress
import json
import re
import tomllib
from collections import Counter, defaultdict
from pathlib import Path

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SCAN_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$")


def _ip(value) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _read_jsonl(path: Path) -> list[dict]:
    out = []
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(record, dict):
                    out.append(record)
    except OSError:
        pass
    return out


def worst(severities) -> str | None:
    known = [s for s in severities if s in SEVERITY_RANK]
    return min(known, key=SEVERITY_RANK.__getitem__) if known else None


# ----------------------------------------------------------------- sources
def load_assets(path: str | None) -> dict[str, dict]:
    """[[assets]] from a site.toml / inventory.toml: {ip: {"name", "cpe"}}."""
    if not path:
        return {}
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    assets = {}
    for asset in data.get("assets", []):
        ip = _ip(asset.get("ip", "")) if isinstance(asset, dict) else None
        if ip:
            assets[ip] = {"name": asset.get("name") or ip, "cpe": asset.get("cpe")}
    return assets


def load_baseline(path: str | None) -> dict:
    data = _read_json(Path(path)) if path else None
    return data if isinstance(data, dict) else {}


def finished_scans(scans_dir: str | None) -> list[dict]:
    """Finished scans, newest first: [{"meta", "devices", "findings"}]."""
    if not scans_dir:
        return []
    root = Path(scans_dir)
    try:
        dirs = sorted((p for p in root.iterdir() if p.is_dir() and SCAN_ID_RE.match(p.name)), reverse=True)
    except OSError:
        return []
    scans = []
    for path in dirs:
        meta = _read_json(path / "meta.json")
        if not isinstance(meta, dict) or meta.get("status") != "done":
            continue
        devices = _read_json(path / "devices.json")
        scans.append({"meta": meta, "devices": devices if isinstance(devices, list) else [],
                      "findings": _read_jsonl(path / "findings.jsonl")})
    return scans


def finding_cves(finding: dict) -> list[str]:
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    cve = evidence.get("cve")
    return [cve] if isinstance(cve, str) and cve.upper().startswith("CVE-") else []


# -------------------------------------------------------------------- merge
def build_devices(*, baseline: dict | None = None, alerts: list[dict] | None = None,
                  scans: list[dict] | None = None, assets: dict[str, dict] | None = None) -> list[dict]:
    """Merge every source into one record per IP address, most at-risk first."""
    baseline, alerts, scans, assets = baseline or {}, alerts or [], scans or [], assets or {}
    devices: dict[str, dict] = {}

    def device(ip: str) -> dict:
        if ip not in devices:
            devices[ip] = {"ip": ip, "name": None, "type": None, "vendor": None, "mac": None,
                           "seen_by": set(), "open_ports": [], "services": [], "ics_identity": {},
                           "talks_to": set(), "first_seen": None, "last_seen": None,
                           "alerts": Counter(), "findings": [], "scan_id": None, "scanned": None}
        return devices[ip]

    def seen(d: dict, ts: str | None) -> None:
        if not ts:
            return
        d["first_seen"] = min(filter(None, [d["first_seen"], ts]))
        d["last_seen"] = max(filter(None, [d["last_seen"], ts]))

    # Passive: the sensor's baseline and its alerts.
    for raw in baseline.get("devices", []):
        if (ip := _ip(raw)):
            d = device(ip)
            d["seen_by"].add("sensor")
            seen(d, baseline.get("saved"))
    for pair in baseline.get("talkers", []):
        src, _, dst = str(pair).partition(">")
        if (a := _ip(src)) and (b := _ip(dst)):
            device(a)["talks_to"].add(b)
            device(b)["talks_to"].add(a)
            device(a)["seen_by"].add("sensor")
            device(b)["seen_by"].add("sensor")
    for alert in alerts:
        if alert.get("alert_type") == "BASELINE_LEARNED":
            continue
        for key in ("source_ip", "dest_ip"):
            if (ip := _ip(alert.get(key, ""))):
                d = device(ip)
                d["seen_by"].add("sensor")
                seen(d, alert.get("timestamp"))
                if key == "source_ip":
                    d["alerts"][str(alert.get("alert_type", "UNKNOWN"))] += 1

    # Active: the newest finished scan that saw each device wins.
    for scan in scans:  # newest first
        meta = scan["meta"]
        by_host = defaultdict(list)
        for finding in scan["findings"]:
            if (ip := _ip(finding.get("host", ""))):
                by_host[ip].append(finding)
        for record in scan["devices"]:
            ip = _ip(record.get("ip", "")) if isinstance(record, dict) else None
            if not ip:
                continue
            d = device(ip)
            passive = meta.get("kind") == "capture"
            d["seen_by"].add("capture" if passive else "scan")
            seen(d, record.get("last_seen") if passive else meta.get("finished"))
            for peer in record.get("talks_to") or []:  # conversations seen in a traffic capture
                if (other := _ip(peer)):
                    d["talks_to"].add(other)
                    device(other)["talks_to"].add(ip)
            if d["scan_id"] is not None:
                continue  # a newer scan already described this device
            d.update({
                "scan_id": meta.get("id"), "scanned": meta.get("finished"),
                "name": record.get("display_name") or record.get("hostname") or record.get("name"),
                "type": record.get("type"), "vendor": record.get("vendor"), "mac": record.get("mac"),
                "open_ports": record.get("open_ports") or [],
                "services": [s for s in record.get("services") or [] if isinstance(s, dict)],
                "ics_identity": record.get("ics_identity") or {},
                "findings": by_host.get(ip, []),
            })

    # Inventory: official names; listed devices exist even if nothing saw them yet.
    for ip, asset in assets.items():
        d = device(ip)
        d["seen_by"].add("inventory")
        d["name"] = asset["name"]
        d["cpe"] = asset.get("cpe")

    out = []
    for d in devices.values():
        findings = d["findings"]
        sev = Counter(f.get("severity") for f in findings if f.get("severity") in SEVERITY_RANK)
        cves = sorted({c for f in findings for c in finding_cves(f)})
        observed = d["seen_by"] - {"inventory"}
        out.append({
            **d,
            "seen_by": sorted(d["seen_by"]),
            "talks_to": sorted(d["talks_to"], key=lambda ip: ipaddress.ip_address(ip)),
            "alerts": dict(d["alerts"]),
            "in_inventory": d["ip"] in assets,
            # Something on the network that nobody listed: the classic rogue/unmanaged device.
            "unknown": bool(assets) and d["ip"] not in assets and bool(observed),
            # Listed but never observed: offline, moved, or simply not scanned yet.
            "not_seen": not observed,
            "finding_counts": dict(sev),
            "worst": worst(sev),
            "cves": cves,
            "kev": any((f.get("evidence") or {}).get("kev") for f in findings if isinstance(f.get("evidence"), dict))
                   or any("[KEV]" in str(f.get("title", "")) for f in findings),
        })
    out.sort(key=lambda d: (SEVERITY_RANK.get(d["worst"] or "", 9), not d["unknown"],
                            ipaddress.ip_address(d["ip"])))
    return out


def network_devices(*, baseline_path: str | None = None, alerts: list[dict] | None = None,
                    scans_dir: str | None = None, inventory_path: str | None = None) -> list[dict]:
    """build_devices() from file locations (any of them may be missing), with firmware tracking."""
    try:
        import firmware
    except ImportError:
        from shared import firmware
    scans = finished_scans(scans_dir)
    devices = build_devices(baseline=load_baseline(baseline_path), alerts=alerts, scans=scans,
                            assets=load_assets(inventory_path))
    return firmware.annotate(devices, scans, firmware.load_targets(inventory_path))


def summarize_devices(devices: list[dict]) -> dict:
    return {
        "total": len(devices),
        "unknown": sum(d["unknown"] for d in devices),
        "with_high_risk": sum(d["worst"] in ("CRITICAL", "HIGH") for d in devices),
        "kev": sum(d["kev"] for d in devices),
        "never_scanned": sum("scan" not in d["seen_by"] and not d["not_seen"] for d in devices),
        "not_seen": sum(d["not_seen"] for d in devices),
    }
