"""
Compliance view: which IEC 62443 / NIST CSF 2.0 controls the findings affect, and which
practices this console shows evidence of.

This is a map for planning, not an audit or a certification. Each control lists the
open findings that work against it (from scans and captures) and, where the console
can see it, evidence that the practice exists (an asset inventory, passive monitoring,
scheduled scans, tracked fixes). A control with no findings is "no gaps found by the
scans", never "compliant": scans cannot see policies, training or physical security.
"""
from __future__ import annotations

from analyst.fixguide import guide_for

SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

CONTROLS: dict[str, dict] = {
    # IEC 62443-3-3 system requirements (and 62443-2-x where the practice lives there)
    "62443 SR 1.1": {"framework": "IEC 62443-3-3", "name": "Human user identification and authentication"},
    "62443 SR 1.5": {"framework": "IEC 62443-3-3", "name": "Authenticator management (passwords, defaults)"},
    "62443 SR 1.13": {"framework": "IEC 62443-3-3", "name": "Access via untrusted networks (remote access)"},
    "62443 SR 3.1": {"framework": "IEC 62443-3-3", "name": "Communication integrity"},
    "62443 SR 4.1": {"framework": "IEC 62443-3-3", "name": "Information confidentiality (encryption in transit)"},
    "62443 SR 5.1": {"framework": "IEC 62443-3-3", "name": "Network segmentation (zones and conduits)"},
    "62443 SR 5.2": {"framework": "IEC 62443-3-3", "name": "Zone boundary protection"},
    "62443 SR 6.2": {"framework": "IEC 62443-3-3", "name": "Continuous monitoring"},
    "62443 SR 7.7": {"framework": "IEC 62443-3-3", "name": "Least functionality (unneeded services off)"},
    "62443-2-1 inventory": {"framework": "IEC 62443-2-1", "name": "Asset inventory"},
    "62443-2-3 patching": {"framework": "IEC 62443-2-3", "name": "Patch management"},
    # NIST CSF 2.0
    "CSF ID.AM-01": {"framework": "NIST CSF 2.0", "name": "Inventories of hardware are maintained"},
    "CSF ID.RA-01": {"framework": "NIST CSF 2.0", "name": "Vulnerabilities in assets are identified"},
    "CSF PR.AA-01": {"framework": "NIST CSF 2.0", "name": "Identities and credentials are managed"},
    "CSF PR.DS-02": {"framework": "NIST CSF 2.0", "name": "Data in transit is protected"},
    "CSF PR.IR-01": {"framework": "NIST CSF 2.0", "name": "Networks are protected from unauthorized access"},
    "CSF PR.PS-01": {"framework": "NIST CSF 2.0", "name": "Configuration management (secure baselines)"},
    "CSF PR.PS-02": {"framework": "NIST CSF 2.0", "name": "Software is maintained and patched"},
    "CSF DE.CM-01": {"framework": "NIST CSF 2.0", "name": "Networks are monitored for adverse events"},
    "CSF RS.MI-02": {"framework": "NIST CSF 2.0", "name": "Incidents and weaknesses are mitigated"},
}

# Fix-guide key -> controls (most findings have a vetted guide; see analyst/fixguide.py).
GUIDE_CONTROLS: dict[str, tuple[str, ...]] = {
    "kev-cve": ("62443-2-3 patching", "CSF PR.PS-02", "CSF ID.RA-01"),
    "cve": ("62443-2-3 patching", "CSF PR.PS-02", "CSF ID.RA-01"),
    "firmware-advisory": ("62443-2-3 patching", "CSF PR.PS-02", "CSF ID.RA-01"),
    "modbus-noauth": ("62443 SR 5.1", "62443 SR 1.1", "CSF PR.IR-01", "CSF PR.AA-01"),
    "modbus-read": ("62443 SR 5.1", "CSF PR.IR-01"),
    "ics-protocol": ("62443 SR 5.1", "62443 SR 1.1", "CSF PR.IR-01"),
    "default-password": ("62443 SR 1.5", "62443 SR 1.1", "CSF PR.AA-01"),
    "internet-inbound": ("62443 SR 1.13", "62443 SR 5.2", "CSF PR.IR-01"),
    "internet-outbound": ("62443 SR 5.2", "CSF PR.IR-01"),
    "ot-commands": ("62443 SR 5.1", "62443 SR 3.1", "CSF PR.IR-01"),
    "ot-recon": ("62443 SR 6.2", "CSF DE.CM-01"),
}
# Fallback by finding category when no guide matches.
CATEGORY_CONTROLS: dict[str, tuple[str, ...]] = {
    "exposure": ("62443 SR 7.7", "62443 SR 5.1", "CSF PR.IR-01", "CSF PR.PS-01"),
    "auth": ("62443 SR 1.1", "CSF PR.AA-01"),
    "version": ("62443-2-3 patching", "CSF PR.PS-02", "CSF ID.RA-01"),
    "config": ("62443 SR 7.7", "CSF PR.PS-01"),
    "inventory": ("62443-2-1 inventory", "CSF ID.AM-01"),
    "crypto": ("62443 SR 4.1", "CSF PR.DS-02"),
    "traffic": ("62443 SR 5.1", "CSF PR.IR-01"),
}
TITLE_HINTS = (("cleartext", ("62443 SR 4.1", "CSF PR.DS-02")), ("encryption", ("62443 SR 4.1", "CSF PR.DS-02")),
               ("unknown device", ("62443-2-1 inventory", "CSF ID.AM-01")))


def controls_for(finding: dict) -> tuple[str, ...]:
    out: list[str] = []
    guide = guide_for(finding)
    if guide and guide.key in GUIDE_CONTROLS:
        out += GUIDE_CONTROLS[guide.key]
    title = str(finding.get("title") or "").lower()
    for word, ids in TITLE_HINTS:
        if word in title:
            out += ids
    if not out:
        out += CATEGORY_CONTROLS.get(str(finding.get("category") or ""), ())
    return tuple(dict.fromkeys(out))


def build(devices: list[dict], *, inventory: bool, sensor_alerts: int, scheduled: int, fixes: list[dict]) -> dict:
    """Per control: open findings (by severity, with examples) and evidence of practice."""
    rows = {cid: {"id": cid, **meta, "findings": 0, "by_severity": {}, "devices": set(), "examples": [],
                  "evidence": []} for cid, meta in CONTROLS.items()}
    for d in devices:
        for f in d.get("findings") or []:
            sev = f.get("severity")
            if sev not in SEV_RANK:
                continue
            for cid in controls_for(f):
                row = rows[cid]
                row["findings"] += 1
                row["by_severity"][sev] = row["by_severity"].get(sev, 0) + 1
                row["devices"].add(d.get("ip"))
                if len(row["examples"]) < 3:
                    row["examples"].append(f"{f.get('host')}: {f.get('title')}")
    # Evidence of practice the console can actually see.
    scanned = sum("scan" in (d.get("seen_by") or []) for d in devices)
    verified = sum(e.get("state") == "verified" for e in fixes)
    evidence = {
        "62443-2-1 inventory": [f"asset inventory file in use ({sum(bool(d.get('in_inventory')) for d in devices)} devices listed)"]
        if inventory else [],
        "CSF ID.AM-01": [f"{len(devices)} devices discovered and tracked"] + (["asset inventory file in use"] if inventory else []),
        "CSF ID.RA-01": [f"{scanned} devices assessed by active scans"] + ([f"{scheduled} scheduled scan(s)"] if scheduled else []),
        "62443 SR 6.2": [f"passive sensor raised {sensor_alerts} alert(s)"] if sensor_alerts else [],
        "CSF DE.CM-01": ([f"passive sensor raised {sensor_alerts} alert(s)"] if sensor_alerts else [])
        + ([f"{scheduled} scheduled scan(s) watch for changes"] if scheduled else []),
        "CSF RS.MI-02": [f"{verified} fix(es) verified by later scans"] if verified else [],
        "62443-2-3 patching": [f"{verified} fix(es) verified by later scans"] if verified else [],
    }
    out = []
    for cid, row in rows.items():
        row["evidence"] = evidence.get(cid, [])
        row["devices"] = len(row["devices"])
        worst = min(row["by_severity"], key=SEV_RANK.get) if row["by_severity"] else None
        row["worst"] = worst
        row["status"] = ("gaps" if row["findings"] else "no_gaps_found")
        out.append(row)
    out.sort(key=lambda r: (r["status"] != "gaps", SEV_RANK.get(r["worst"] or "", 9), -r["findings"], r["id"]))
    frameworks = {}
    for r in out:
        fw = frameworks.setdefault(r["framework"].split(" ")[0] + (" CSF" if "CSF" in r["framework"] else ""),
                                   {"controls": 0, "with_gaps": 0})
        fw["controls"] += 1
        fw["with_gaps"] += r["status"] == "gaps"
    return {"controls": out, "frameworks": frameworks,
            "disclaimer": "Planning aid, not an audit: scans cannot see policies, training, procedures or "
                          "physical security. \"No gaps found\" means no scanner finding maps to the control."}
