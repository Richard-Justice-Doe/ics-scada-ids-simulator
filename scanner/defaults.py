"""
Default-password risk: device families known to ship with a default or empty
administrator password, recognised from what the scan already saw.

Read-only by design. The scanner never tries a login and this module contains no
passwords. It only says "this kind of device is commonly left on its factory
password; check that yours was changed", with the evidence that identified it
(web page title, server header, banner, network-card maker or controller
identity). Engineers confirm it themselves with the site's own credentials.

Sources: vendor manuals and public advisories (e.g. CISA ICS advisories on
default credentials, vendor hardening guides).
"""
from __future__ import annotations

from scanner.findings import Finding

# (key, family label, words looked for (lower case), management ports where it applies or () for any)
FAMILIES: tuple[tuple[str, str, tuple[str, ...], tuple[int, ...]], ...] = (
    ("moxa-nport", "Moxa NPort / serial device server", ("nport", "moxa"), ()),
    ("lantronix", "Lantronix device server", ("lantronix",), ()),
    ("digi", "Digi serial / cellular gateway", ("digi international", "digi connect", "transport wr"), ()),
    ("schneider-web", "Schneider Electric controller web server", ("modicon", "schneider electric"), (80, 443, 21)),
    ("siemens-scalance", "Siemens SCALANCE switch / router", ("scalance",), (80, 443, 22, 23)),
    ("ab-enbt", "Allen-Bradley EtherNet/IP module web page", ("allen-bradley", "rockwell automation"), (80, 443)),
    ("redlion", "Red Lion HMI / gateway", ("red lion",), (80, 443)),
    ("hikvision", "Hikvision camera / recorder", ("hikvision",), ()),
    ("dahua", "Dahua camera / recorder", ("dahua",), ()),
    ("axis", "Axis camera (older firmware)", ("axis communications",), ()),
    ("ubiquiti", "Ubiquiti access point / router (older firmware)", ("ubiquiti", "airos", "unifi"), (22, 80, 443)),
    ("mikrotik", "MikroTik RouterOS (older versions)", ("mikrotik", "routeros"), ()),
    ("consumer-router", "Consumer / SOHO router", ("tp-link", "netgear", "d-link", "linksys", "tenda", "zyxel"),
     (22, 23, 80, 443, 8080)),
    ("printer", "Network printer admin page", ("jetdirect", "laserjet", "officejet", "brother", "kyocera", "ricoh",
                                               "xerox", "lexmark"), (80, 443, 8080)),
    ("raspberry-pi", "Raspberry Pi (default OS image)", ("raspbian", "raspberry pi"), (22, 5900)),
    ("tomcat", "Apache Tomcat manager", ("apache tomcat",), ()),
    ("grafana", "Grafana dashboard", ("grafana",), ()),
)


def _sources(host, vendor: str | None) -> list[tuple[str, int, str]]:
    """(where, port, text) for every piece of identifying text the scan collected."""
    out = []
    if vendor:
        out.append(("network-card maker", 0, vendor))
    for port, svc in host.services.items():
        for field in ("title", "server", "product"):
            if svc.get(field):
                out.append((f"{field} on port {port}", port, str(svc[field])))
    for port, banner in host.banners.items():
        out.append((f"banner on port {port}", port, str(banner)))
    identity = (host.modbus or {}).get("identity") or {}
    if identity:
        out.append(("controller identity", 502, " ".join(str(v) for v in identity.values())))
    return out


def default_credential_findings(host, vendor: str | None = None) -> list[Finding]:
    """At most one finding per device: the first matching family, with its evidence."""
    if not host.open_ports:
        return []  # nothing to log in to
    sources = _sources(host, vendor)
    for key, label, words, ports in FAMILIES:
        if ports and not set(ports) & set(host.open_ports):
            continue  # its management interface is not reachable
        for where, port, text in sources:
            low = text.lower()
            word = next((w for w in words if w in low), None)
            if not word:
                continue
            mgmt = sorted(set(ports) & set(host.open_ports)) if ports else sorted(host.open_ports)[:6]
            return [Finding(
                host=host.ip, port=port if port in host.open_ports else (mgmt[0] if mgmt else 0),
                title=f"Default password risk: {label}", severity="MEDIUM", category="auth",
                detail=(f"Identified as {label} ({where}: \"{text[:80]}\"). This kind of device is known to ship "
                        "with a default or empty administrator password, which is often never changed. "
                        "The scanner did not try to log in."),
                recommendation=("Log in yourself with the site's credentials and confirm the factory password was "
                                "changed; disable unused accounts and services (telnet, FTP); allow the management "
                                f"interface (ports {', '.join(map(str, mgmt))}) only from engineering hosts."),
                evidence={"family": key, "matched": word, "where": where},
            )]
    return []
