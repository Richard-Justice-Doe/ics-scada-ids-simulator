"""
Turn discovered devices into findings (problems to fix) and device summaries.

All checks reason over what discovery observed: no extra packets, never a
write to a device. Three sources of vulnerability information:

  1. exposure checks: risky services that are reachable at all (Telnet, VNC,
     Docker API, unauthenticated databases, industrial protocols, ...);
  2. built-in version checks (signatures.py), which work offline;
  3. the downloaded NVD + CISA KEV database (cve_feed.py), matched against the
     product/version each service announced, the Modbus device identity, and
     the CPEs in your asset inventory.
"""
from __future__ import annotations

from collections import Counter

from scanner import cve_feed
from scanner.discover import ICS_PORTS, Host
from scanner.defaults import default_credential_findings
from scanner.fingerprint import INDUSTRIAL_PORTS, guess_type, mac_vendor
from scanner.findings import SEVERITY_ORDER, Finding
from scanner.signatures import builtin_matches, match_cves

# port -> (severity, title, why, fix)
EXPOSURES = {
    23: ("HIGH", "Telnet enabled", "Telnet sends passwords and every command in cleartext.",
         "Disable Telnet; use SSH through a hardened jump host."),
    5900: ("HIGH", "VNC exposed", "VNC often has a weak or no password and gives full control of the screen.",
           "Remove direct VNC access; use an authenticated jump host with MFA."),
    5901: ("HIGH", "VNC exposed", "VNC often has a weak or no password and gives full control of the screen.",
           "Remove direct VNC access; use an authenticated jump host with MFA."),
    5800: ("HIGH", "VNC web client exposed", "VNC often has a weak or no password and gives full control of the screen.",
           "Remove direct VNC access; use an authenticated jump host with MFA."),
    2375: ("CRITICAL", "Docker API exposed without TLS",
           "Anyone who can reach this port can start containers as root and take over the host.",
           "Disable the Docker TCP socket or require TLS client certificates; block the port."),
    5555: ("CRITICAL", "Android Debug Bridge (ADB) exposed",
           "ADB over the network gives a shell on the device without a password.",
           "Turn off network debugging on the device."),
    4786: ("CRITICAL", "Cisco Smart Install exposed",
           "Smart Install can be abused to replace the switch's configuration or firmware "
           "(CVE-2018-0171, actively exploited).", "Disable Smart Install ('no vstack') and block port 4786."),
    6379: ("HIGH", "Redis reachable", "Redis is often run without a password; attackers can read data or "
           "write files to take over the server.", "Require a password (or ACLs), bind to localhost or firewall it."),
    27017: ("HIGH", "MongoDB reachable", "MongoDB is often exposed without authentication, leaking or "
            "losing all data.", "Enable authentication and restrict access to application servers."),
    9200: ("HIGH", "Elasticsearch reachable", "Elasticsearch is often exposed without authentication.",
           "Enable security features (authentication, TLS) and restrict access."),
    11211: ("HIGH", "Memcached reachable", "Memcached has no authentication and can be abused for data "
            "theft and traffic amplification.", "Bind to localhost or firewall it."),
    21: ("MEDIUM", "FTP enabled", "FTP sends passwords in cleartext; on PLCs/HMIs it is often used for "
         "firmware or project transfer.", "Disable FTP or restrict it to the engineering station; prefer SFTP."),
    80: ("MEDIUM", "Unencrypted web management (HTTP)", "Web pages over HTTP expose passwords and sessions on the network.",
         "Enable HTTPS, change default passwords, restrict access to management hosts."),
    8080: ("MEDIUM", "Unencrypted web management (HTTP-alt)", "Web pages over HTTP expose passwords and sessions on the network.",
           "Enable HTTPS, change default passwords, restrict access to management hosts."),
    3389: ("MEDIUM", "RDP exposed", "Remote Desktop is a top way into networks; password guessing and "
           "exploited flaws are common.", "Allow RDP only from a hardened jump host with MFA; keep Windows patched."),
    445: ("MEDIUM", "Windows file sharing (SMB) reachable", "SMB is a common route for ransomware and "
          "worms (e.g. EternalBlue/WannaCry).", "Allow SMB only between hosts that need it; disable SMBv1; keep Windows patched."),
    5985: ("MEDIUM", "WinRM over HTTP reachable", "Windows remote management without TLS.",
           "Use WinRM over HTTPS (5986) and restrict it to admin hosts."),
    1433: ("MEDIUM", "Database reachable (SQL Server)", "Databases should not be reachable from the whole network.",
           "Restrict database ports to the application servers that need them."),
    1521: ("MEDIUM", "Database reachable (Oracle)", "Databases should not be reachable from the whole network.",
           "Restrict database ports to the application servers that need them."),
    3306: ("MEDIUM", "Database reachable (MySQL/MariaDB)", "Databases should not be reachable from the whole network.",
           "Restrict database ports to the application servers that need them."),
    5432: ("MEDIUM", "Database reachable (PostgreSQL)", "Databases should not be reachable from the whole network.",
           "Restrict database ports to the application servers that need them."),
    1883: ("MEDIUM", "MQTT without encryption", "MQTT on 1883 is cleartext and often has no authentication; "
           "anyone can read or inject IoT/OT messages.", "Use MQTT over TLS (8883) with authentication."),
    554: ("MEDIUM", "Video stream (RTSP) reachable", "Cameras often allow viewing streams with default or no passwords.",
          "Change default passwords and restrict camera access to the video system."),
    389: ("MEDIUM", "LDAP without encryption", "Directory queries and binds can expose passwords.",
          "Use LDAPS (636) or StartTLS; restrict access."),
    10000: ("MEDIUM", "Webmin reachable", "Server administration panel exposed; Webmin has had serious flaws.",
            "Restrict to management hosts and keep it updated."),
    8291: ("MEDIUM", "MikroTik Winbox reachable", "Router management exposed; Winbox has been exploited in the past.",
           "Restrict management to admin hosts and keep RouterOS updated."),
    7547: ("MEDIUM", "TR-069 management reachable", "ISP remote management interface; has been mass-exploited.",
           "Disable or restrict TR-069 on the router."),
    6443: ("MEDIUM", "Kubernetes API reachable", "Cluster control plane exposed to the network.",
           "Restrict access to administrators; ensure anonymous access is disabled."),
    10250: ("MEDIUM", "Kubelet API reachable", "Node agent exposed; misconfigured kubelets allow running commands.",
            "Disable anonymous kubelet access and restrict the port."),
    2181: ("MEDIUM", "ZooKeeper reachable", "Often runs without authentication.", "Restrict access."),
    5601: ("MEDIUM", "Kibana reachable", "Dashboards and data may be exposed.", "Require authentication and restrict access."),
    8086: ("MEDIUM", "InfluxDB reachable", "Time-series data (often OT process data) may be exposed.",
           "Enable authentication and restrict access."),
    2049: ("MEDIUM", "NFS file sharing reachable", "Shared folders may be mountable without authentication.",
           "Restrict exports to specific hosts."),
    873: ("MEDIUM", "rsync reachable", "rsync modules are sometimes readable without authentication.",
          "Require authentication and restrict access."),
    1080: ("MEDIUM", "SOCKS proxy reachable", "Open proxies let attackers pivot through the network.",
           "Restrict or remove the proxy."),
    135: ("LOW", "Microsoft RPC reachable", "Windows RPC endpoint mapper reveals services and is used for attacks.",
          "Restrict to hosts that need it."),
    139: ("LOW", "NetBIOS reachable", "Legacy Windows networking reveals names and shares.", "Disable NetBIOS over TCP/IP if unused."),
    110: ("LOW", "POP3 without encryption", "Mail passwords sent in cleartext.", "Use POP3S (995)."),
    143: ("LOW", "IMAP without encryption", "Mail passwords sent in cleartext.", "Use IMAPS (993)."),
    9100: ("LOW", "Raw printing port reachable", "Anyone can send print jobs and printer commands (PJL).",
           "Restrict printing to the print server."),
    515: ("LOW", "LPD printing reachable", "Legacy printing protocol without authentication.", "Restrict printing to the print server."),
    111: ("LOW", "rpcbind reachable", "Reveals RPC services such as NFS.", "Restrict if not needed."),
    3128: ("LOW", "HTTP proxy reachable", "Check it is not an open proxy.", "Restrict to the clients that need it."),
}


def _cap(severity: str, ceiling: str) -> str:
    """The less severe of severity and ceiling."""
    return severity if SEVERITY_ORDER.get(severity, 99) >= SEVERITY_ORDER[ceiling] else ceiling


def _cve_finding(host_ip: str, port: int, hit: dict, where: str) -> Finding:
    base = hit.get("severity") or "MEDIUM"
    if hit["kev"]:
        severity = "CRITICAL" if hit["confidence"] != "product" else "HIGH"
    elif hit["confidence"] == "product":
        severity = _cap(base, "MEDIUM")
    else:
        severity = base
    prefix = "Possibly affected by" if hit["confidence"] == "product" else "Affected by"
    kev_note = " Listed in CISA KEV (known to be exploited in the wild)." if hit["kev"] else ""
    action = (hit.get("kev_info") or {}).get("required_action") or "Apply the vendor's fix or mitigations."
    return Finding(
        host=host_ip, port=port,
        title=f"{prefix} {hit['id']}" + (" [KEV]" if hit["kev"] else ""),
        severity=severity, category="version",
        detail=(f"{where}: {hit['description'][:300]} (CVSS {hit['cvss']}, match confidence "
                f"{hit['confidence']}).{kev_note}"),
        recommendation=action,
        evidence={"cve": hit["id"], "confidence": hit["confidence"], "kev": hit["kev"], "criteria": hit["criteria"]},
    )


def _service_vulns(host: Host, port: int, svc: dict, cache: dict | None, seen: set) -> list[Finding]:
    out: list[Finding] = []
    product = svc.get("product")
    version = svc.get("version")
    where = f"{product} {version}" if version else str(product)
    kev = (cache or {}).get("kev", {})
    for rule in builtin_matches(svc.get("product_key"), version):
        if rule["id"] in seen:
            continue
        seen.add(rule["id"])
        exploited = rule["id"] in kev  # keep the CISA "actively exploited" flag when the database has it
        out.append(Finding(
            host=host.ip, port=port, title=f"{rule['id']}: {rule['title']}" + (" [KEV]" if exploited else ""),
            severity="CRITICAL" if exploited else rule["severity"], category="version",
            detail=f"{where}: {rule['detail']}"
                   + (" Listed in CISA KEV (known to be exploited in the wild)." if exploited else ""),
            recommendation=rule["fix"],
            evidence={"cve": rule["id"], "source": "built-in check", "product": product, "version": version,
                      "kev": exploited},
        ))
    if cache:
        for cpe in svc.get("cpes", []):
            for hit in cve_feed.match(cache, cpe=cpe):
                if hit["id"] in seen:
                    continue
                seen.add(hit["id"])
                out.append(_cve_finding(host.ip, port, hit, where))
    return out


def _http_findings(host: Host, port: int, svc: dict) -> list[Finding]:
    out = []
    http = svc.get("http") or {}
    tls = svc.get("tls")
    if http.get("auth", "").lower() == "basic" and not tls:
        out.append(Finding(host=host.ip, port=port, title="Password sent in cleartext (HTTP Basic auth)",
                           severity="MEDIUM", category="config",
                           detail="The web login uses Basic authentication over plain HTTP, so the password "
                                  "can be read by anyone on the network path.",
                           recommendation="Enable HTTPS on the device and change the password."))
    if tls in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(Finding(host=host.ip, port=port, title=f"Outdated encryption ({tls})", severity="MEDIUM",
                           category="config", detail=f"The service still accepts {tls}, which is deprecated and weak.",
                           recommendation="Enable TLS 1.2 or newer only; update the device firmware."))
    return out


def _assess_host(host: Host, cache: dict | None, inventory: dict | None) -> list[Finding]:
    out: list[Finding] = []
    known = (inventory or {}).get(host.ip)
    first_port = min(host.open_ports) if host.open_ports else 0
    ics_open = [p for p in host.open_ports if p in ICS_PORTS]

    if inventory is not None and known is None:
        out.append(Finding(
            host=host.ip, port=first_port, title="Unknown device (not in inventory)",
            severity="HIGH" if ics_open else "MEDIUM", category="inventory",
            detail=(f"Responds on {sorted(host.open_ports)}" if host.open_ports else "Present on the network")
                   + " but is not listed in the asset inventory. Unmanaged devices are unpatched by definition "
                     "and may be rogue.",
            recommendation="Identify the owner; add it to the inventory or remove it from the network.",
        ))

    if not host.open_ports:
        how = ", ".join(host.found_by) or "network response"
        out.append(Finding(
            host=host.ip, port=0, title="Device found (no common services open)", severity="INFO",
            category="discovery",
            detail=f"Detected by {how}. None of the checked ports accepted a connection"
                   + (" (all were silently dropped: firewalled)." if not host.answered else "."),
            recommendation="Confirm what this device is; a thorough scan checks more ports.",
        ))

    for port, name in sorted(host.open_ports.items()):
        svc = host.services.get(port, {})
        banner = host.banners.get(port)
        version_text = f" {svc['product']} {svc.get('version') or ''}".rstrip() if svc.get("product") else ""
        out.append(Finding(
            host=host.ip, port=port, title=f"{name} service reachable", severity="INFO", category="discovery",
            detail=f"TCP {port} ({name}) accepted a connection.{(' Runs' + version_text + '.') if version_text else ''}"
                   + (f" Banner: {banner}" if banner else ""),
            recommendation="Confirm this service is needed and only reachable from the hosts that need it.",
            evidence={"banner": banner} if banner else {},
        ))
        if port in EXPOSURES:
            severity, title, why, fix = EXPOSURES[port]
            out.append(Finding(host=host.ip, port=port, title=title, severity=severity,
                               category="exposure", detail=why, recommendation=fix))
        elif port in ICS_PORTS and port != 502:
            out.append(Finding(
                host=host.ip, port=port, title=f"Industrial protocol reachable: {name}", severity="HIGH",
                category="auth",
                detail=f"{name} usually has no authentication: anyone who can reach port {port} can read or "
                       "change the controller, and often stop it or load new logic.",
                recommendation="Allow this port only from engineering/HMI hosts (firewall/ACL) and segment the "
                               "OT network; watch it with the passive sensor.",
            ))
        out.extend(_http_findings(host, port, svc))

    seen: set[str] = set()
    for port, svc in sorted(host.services.items()):
        if svc.get("product"):
            out.extend(_service_vulns(host, port, svc, cache, seen))

    if 502 in host.open_ports:
        mb = host.modbus or {}
        out.append(Finding(
            host=host.ip, port=502, title="Modbus/TCP has no authentication or encryption",
            severity="HIGH", category="auth",
            detail="Modbus/TCP is unauthenticated and cleartext by design; any host that can reach port 502 can "
                   "issue read AND write commands to this device.",
            recommendation="Allow port 502 only from known HMI/engineering hosts (firewall/ACL), segment the OT "
                           "network, and run the passive sensor to alert on writes.",
        ))
        if mb.get("unauth_read"):
            out.append(Finding(
                host=host.ip, port=502, title="Unauthenticated holding-register read confirmed",
                severity="MEDIUM", category="auth",
                detail="The scanner read holding register 0 without credentials: process data is exposed.",
                recommendation="Place the device behind access control; monitor for unexpected clients.",
                evidence={"read_holding_registers": "HR0 ok"},
            ))
        identity = mb.get("identity") or {}
        if identity:
            label = ", ".join(f"{k}={v}" for k, v in identity.items())
            out.append(Finding(
                host=host.ip, port=502, title="Device identity disclosed", severity="LOW", category="config",
                detail=f"Read Device Identification returned: {label}",
                recommendation="Vendor/model/firmware disclosure helps attackers pick exploits; limit who can "
                               "reach the device.",
                evidence=identity,
            ))
        if cache and identity:
            for hit in cve_feed.match(cache, identity=identity):
                if hit["id"] not in seen:
                    seen.add(hit["id"])
                    out.append(_cve_finding(host.ip, 502, hit, "Device firmware"))
        for sig in match_cves(identity):
            out.append(Finding(
                host=host.ip, port=502, title=f"Firmware matches curated advisory {sig['id']}",
                severity=sig.get("severity", "HIGH"), category="version", detail=sig["detail"],
                recommendation=sig.get("recommendation", "Patch/upgrade firmware."),
                evidence={"advisory": sig["id"], "matched": identity},
            ))

    out.extend(default_credential_findings(host, mac_vendor(host.mac, (cache or {}).get("oui"))))

    cpe = (known or {}).get("cpe")
    if cache and cpe:
        for hit in cve_feed.match(cache, cpe=cpe):
            if hit["id"] not in seen:
                seen.add(hit["id"])
                out.append(_cve_finding(host.ip, first_port, hit, f"Inventory product ({cpe})"))
    return out


def assess(hosts: list[Host], *, cve_cache: dict | None = None, inventory: dict | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for host in hosts:
        findings.extend(_assess_host(host, cve_cache, inventory))
    return findings


ROLE_NAMES = {"gateway": "Network gateway (router)", "self": "This scanner"}


def _short_dns(name: str | None) -> str | None:
    """'ics-plc.ics-lab' stays as is; drop only the generic '.local' / '.lan' suffixes."""
    if not name:
        return None
    for suffix in (".local", ".lan", ".home", ".localdomain"):
        if name.lower().endswith(suffix):
            return name[: -len(suffix)]
    return name


def device_name(host: Host, inventory_name: str | None = None) -> tuple[str | None, str | None]:
    """The best human-readable name for a device and where it came from."""
    identity = (host.modbus or {}).get("identity") or {}
    controller = " ".join(x for x in (identity.get("VendorName"), identity.get("ProductName")
                                      or identity.get("ProductCode")) if x)
    titles = [s.get("title") for _, s in sorted(host.services.items()) if s.get("title")]
    for name, source in (
        (inventory_name, "inventory"),
        (_short_dns(host.hostname), "dns"),
        (host.netbios_name, "netbios"),
        (_short_dns(host.mdns_name), "mdns"),
        (controller, "modbus"),
        (titles[0] if titles else None, "web page"),
        (ROLE_NAMES.get(host.role or ""), "role"),
    ):
        if name:
            return name, source
    return None, None


def describe(hosts: list[Host], findings: list[Finding], *, cve_cache: dict | None = None,
             inventory: dict | None = None) -> list[dict]:
    """One summary per device for the console and report, worst first."""
    oui = (cve_cache or {}).get("oui")
    problems: dict[str, Counter] = {}
    for f in findings:
        if f.severity != "INFO":
            problems.setdefault(f.host, Counter())[f.severity] += 1
    devices = []
    for host in hosts:
        counts = problems.get(host.ip, Counter())
        worst = min(counts, key=lambda s: SEVERITY_ORDER.get(s, 99)) if counts else None
        identity = (host.modbus or {}).get("identity") or {}
        inventory_name = ((inventory or {}).get(host.ip) or {}).get("name")
        display, source = device_name(host, inventory_name)
        services = {p: {"service": n} for p, n in host.open_ports.items()}
        services.update(host.services)
        kind = guess_type(set(host.open_ports), host.services)
        if host.role == "gateway" and not set(host.open_ports) & INDUSTRIAL_PORTS:
            kind = "Network gateway (router)"
        devices.append({
            "ip": host.ip,
            "name": inventory_name,
            "display_name": display,
            "name_source": source,
            "hostname": host.hostname,
            "netbios_name": host.netbios_name,
            "mdns_name": host.mdns_name,
            "role": host.role,
            "mac": host.mac,
            "vendor": mac_vendor(host.mac, oui),
            "type": kind,
            "found_by": host.found_by,
            "firewalled": not host.answered,
            "open_ports": sorted(host.open_ports),
            "ports_checked": host.ports_checked,
            "services": [
                {"port": p, "service": s.get("service") or host.open_ports.get(p), "product": s.get("product"),
                 "version": s.get("version"), "tls": s.get("tls"), "title": s.get("title"),
                 "banner": host.banners.get(p)}
                for p, s in sorted(services.items())
            ],
            "ics_identity": identity,
            "problems": dict(counts),
            "problem_count": sum(counts.values()),
            "worst": worst,
        })
    devices.sort(key=lambda d: (SEVERITY_ORDER.get(d["worst"], 99), [int(x) for x in d["ip"].split(".")]
                                if "." in d["ip"] else [0]))
    return devices
