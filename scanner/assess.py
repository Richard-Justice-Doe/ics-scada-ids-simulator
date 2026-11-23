"""
Weakness assessment for discovered ICS assets.

Turns read-only discovery results into Findings. All checks reason over what
discovery already observed - no extra packets, and never a write to live
equipment. Severity reflects ICS risk: reachable, unauthenticated control
protocols and remote-control services are the headline problems in OT.

CVE findings come from the offline NVD/KEV cache (cve_feed.py) and the
hand-curated signatures (signatures.py). Nothing is invented: a CVE is only
reported when cached NVD data matches the asset, with the match confidence.
"""
from __future__ import annotations

from scanner import cve_feed
from scanner.discover import Host
from scanner.findings import SEVERITY_ORDER, Finding
from scanner.signatures import match_cves

# port -> (severity, title, why, fix)
INSECURE_SERVICES = {
    23: ("HIGH", "Telnet enabled",
         "Telnet sends credentials and every command in cleartext.",
         "Disable Telnet; use SSH through a hardened jump host."),
    5900: ("HIGH", "VNC exposed",
           "VNC on HMIs often has a weak or no password and gives full operator control.",
           "Remove direct VNC access; use an authenticated jump host with MFA."),
    21: ("MEDIUM", "FTP enabled",
         "FTP is cleartext and on PLCs/HMIs is often used for firmware or project transfer.",
         "Disable FTP or restrict it to the engineering station; prefer SFTP."),
    80: ("MEDIUM", "Unencrypted web management (HTTP)",
         "Web management over HTTP exposes credentials and sessions on the network.",
         "Enable HTTPS, change default credentials, restrict access to engineering hosts."),
    8080: ("MEDIUM", "Unencrypted web management (HTTP-alt)",
           "Web management over HTTP exposes credentials and sessions on the network.",
           "Enable HTTPS, change default credentials, restrict access to engineering hosts."),
    3389: ("MEDIUM", "RDP exposed",
           "RDP is a top initial-access path into OT; brute force and exploited CVEs are common.",
           "Allow RDP only from a hardened jump host with MFA; keep hosts patched."),
}


def _cap(severity: str, ceiling: str) -> str:
    """Return the less severe of severity and ceiling."""
    return severity if SEVERITY_ORDER.get(severity, 99) >= SEVERITY_ORDER[ceiling] else ceiling


def _cve_findings(host: Host, port: int, identity: dict, cpe: str | None, cache: dict | None) -> list[Finding]:
    out: list[Finding] = []
    if cache:
        for hit in cve_feed.match(cache, identity=identity, cpe=cpe):
            base = hit.get("severity") or "MEDIUM"
            if hit["kev"]:
                severity = "CRITICAL" if hit["confidence"] != "product" else "HIGH"
            elif hit["confidence"] == "product":
                severity = _cap(base, "MEDIUM")
            else:
                severity = base
            prefix = "Possibly affected by" if hit["confidence"] == "product" else "Affected by"
            kev_note = " Listed in CISA KEV (known exploited in the wild)." if hit["kev"] else ""
            action = (hit.get("kev_info") or {}).get("required_action") or "Apply the vendor fix or mitigations."
            out.append(Finding(
                host=host.ip, port=port,
                title=f"{prefix} {hit['id']}" + (" [KEV]" if hit["kev"] else ""),
                severity=severity, category="version",
                detail=(f"{hit['description'][:300]} (CVSS {hit['cvss']}, match confidence "
                        f"{hit['confidence']}, CPE {hit['criteria']}).{kev_note}"),
                recommendation=action,
                evidence={"cve": hit["id"], "confidence": hit["confidence"], "kev": hit["kev"],
                          "criteria": hit["criteria"]},
            ))
    for sig in match_cves(identity):
        out.append(Finding(
            host=host.ip, port=port,
            title=f"Firmware matches curated advisory {sig['id']}",
            severity=sig.get("severity", "HIGH"), category="version",
            detail=sig["detail"],
            recommendation=sig.get("recommendation", "Patch/upgrade firmware."),
            evidence={"advisory": sig["id"], "matched": identity},
        ))
    return out


def _assess_host(host: Host, cache: dict | None, inventory: dict | None) -> list[Finding]:
    out: list[Finding] = []
    known = (inventory or {}).get(host.ip)

    if inventory is not None and known is None:
        out.append(Finding(
            host=host.ip, port=min(host.open_ports),
            title="Unknown asset (not in inventory)",
            severity="HIGH" if any(p in host.open_ports for p in (502, 102, 20000, 44818)) else "MEDIUM",
            category="inventory",
            detail=f"Responds on {sorted(host.open_ports)} but is not listed in the asset inventory. "
                   "Unmanaged devices on an OT network are unpatched by definition and may be rogue.",
            recommendation="Identify the owner; add it to the inventory or remove it from the network.",
        ))

    for port, name in sorted(host.open_ports.items()):
        banner = host.banners.get(port)
        out.append(Finding(
            host=host.ip, port=port,
            title=f"{name} service reachable",
            severity="INFO", category="discovery",
            detail=f"TCP {port} ({name}) accepted a connection from the scanner."
                   + (f" Banner: {banner}" if banner else ""),
            recommendation="Confirm this exposure is intended; ICS services should only be "
                           "reachable from the hosts that need them.",
            evidence={"banner": banner} if banner else {},
        ))
        if port in INSECURE_SERVICES:
            severity, title, why, fix = INSECURE_SERVICES[port]
            out.append(Finding(host=host.ip, port=port, title=title, severity=severity,
                               category="config", detail=why, recommendation=fix))

    if 502 in host.open_ports:
        mb = host.modbus or {}
        out.append(Finding(
            host=host.ip, port=502,
            title="Modbus/TCP has no authentication or encryption",
            severity="HIGH", category="auth",
            detail="Modbus/TCP is unauthenticated and cleartext by design; any host that can reach "
                   "port 502 can issue read AND write function codes to this device.",
            recommendation="Allow port 502 only from known HMI/engineering hosts (firewall/ACL), "
                           "segment the OT network, and run the passive sensor to alert on writes.",
        ))
        if mb.get("unauth_read"):
            out.append(Finding(
                host=host.ip, port=502,
                title="Unauthenticated holding-register read confirmed",
                severity="MEDIUM", category="auth",
                detail="The scanner read holding register 0 without credentials: process data is exposed.",
                recommendation="Place the device behind access control; monitor for unexpected clients.",
                evidence={"read_holding_registers": "HR0 ok"},
            ))
        identity = mb.get("identity") or {}
        if identity:
            label = ", ".join(f"{k}={v}" for k, v in identity.items())
            out.append(Finding(
                host=host.ip, port=502,
                title="Device identity disclosed",
                severity="LOW", category="config",
                detail=f"Read Device Identification returned: {label}",
                recommendation="Vendor/model/firmware disclosure helps attackers pick exploits; "
                               "limit who can reach the device.",
                evidence=identity,
            ))
        cpe = (known or {}).get("cpe")
        if identity or cpe:
            out.extend(_cve_findings(host, 502, identity, cpe, cache))
    elif known and known.get("cpe"):
        out.extend(_cve_findings(host, min(host.open_ports), {}, known["cpe"], cache))
    return out


def assess(hosts: list[Host], *, cve_cache: dict | None = None, inventory: dict | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for host in hosts:
        findings.extend(_assess_host(host, cve_cache, inventory))
    return findings
