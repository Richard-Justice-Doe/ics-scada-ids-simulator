"""
Custom searches: scan for one kind of device only (servers, Wi-Fi access points, ...).

Every search still finds every live address (phase 1 is cheap and the scanner
cannot know what a device is before it looks). The target then:
  * picks the ports checked in phase 2 (with the Standard profile the target's
    own short list replaces the usual one, so a focused search is faster);
  * keeps only the devices whose evidence matches the target (open ports,
    network-card maker, web page titles and server banners, names).

Matching is evidence based, never a guess dressed up as fact: each kept device
carries `match_reason`, the evidence that made it match. A device that shows
nothing (firewalled, no open ports, unknown maker) is not kept.
"""
from __future__ import annotations

from scanner.fingerprint import INDUSTRIAL_PORTS

# ---------------------------------------------------------------- evidence
# Lower-case words looked for in the network-card maker (needs the OUI list from
# "Update vulnerability data"), web page titles, server headers and banners.
AP_WORDS = ("ubiquiti", "unifi", "aruba", "ruckus", "meraki", "cambium", "engenius", "omada",
            "aerohive", "extreme networks", "mist systems", "grandstream", "access point",
            "wireless", "wi-fi", "wifi", "airos", "instant on", "openwrt", "dd-wrt")
NETWORK_WORDS = ("cisco", "juniper", "fortinet", "fortigate", "palo alto", "mikrotik", "routeros",
                 "netgear", "tp-link", "tplink", "d-link", "zyxel", "huawei", "sonicwall", "watchguard",
                 "sophos", "pfsense", "opnsense", "draytek", "arista", "brocade", "hirschmann",
                 "ruggedcom", "westermo", "router", "switch", "firewall")
ICS_WORDS = ("siemens", "schneider", "rockwell", "allen-bradley", "allen bradley", "omron", "mitsubishi",
             "beckhoff", "phoenix contact", "wago", "moxa", "abb", "honeywell", "emerson", "yokogawa",
             "ge fanuc", "ge intelligent", "b&r", "lantronix", "red lion", "prosoft", "simatic",
             "modicon", "plc", "hmi", "scada")
CAMERA_WORDS = ("hikvision", "dahua", "axis communications", "hanwha", "uniview", "reolink", "amcrest",
                "vivotek", "mobotix", "avigilon", "milestone", "camera", "nvr", "dvr", "ipcam", "webcam")
PRINTER_WORDS = ("brother", "canon", "epson", "lexmark", "xerox", "kyocera", "ricoh", "konica",
                 "sharp", "printer", "laserjet", "officejet", "jetdirect", "mfp")
SERVER_WORDS = ("apache", "nginx", "iis", "tomcat", "jetty", "lighttpd", "exchange", "sharepoint",
                "vmware esxi", "proxmox", "synology", "qnap", "truenas", "windows server", "ubuntu",
                "debian", "centos", "red hat", "rocky", "postgres", "mysql", "mariadb", "openssh",
                "postfix", "exim", "dovecot", "samba", "kubernetes", "docker")
WORKSTATION_WORDS = ("desktop", "laptop", "workstation", "-pc", "macbook", "imac")

# Ports that by themselves say "this is a server".
SERVER_PORTS = frozenset({25, 53, 88, 110, 143, 389, 465, 587, 636, 993, 995, 1433, 1521, 2049,
                          2375, 3268, 3306, 5432, 5985, 5986, 6379, 6443, 9200, 10250, 11211, 27017})
WEB_PORTS = frozenset({80, 443, 8000, 8080, 8443, 8888, 3000, 5000, 9000, 9090})
PRINTER_PORTS = frozenset({9100, 515, 631})
CAMERA_PORTS = frozenset({554, 8554, 37777, 34567, 1935})
NETWORK_PORTS = frozenset({8291, 8728, 8729, 7547, 4786, 179, 830})
WORKSTATION_PORTS = frozenset({135, 139, 445, 3389, 5357, 7680, 5900, 62078})

TARGETS: dict[str, dict] = {
    "all": {
        "label": "Every device",
        "help": "Everything that answers on the network.",
        "ports": None,
    },
    "servers": {
        "label": "Servers",
        "help": "File, web, mail, database, directory (domain controller) and virtualisation servers.",
        "ports": [22, 21, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 636, 993, 995,
                  1433, 1521, 2049, 2375, 3000, 3268, 3306, 3389, 5000, 5432, 5900, 5985, 5986, 6379,
                  6443, 8000, 8080, 8443, 8888, 9000, 9090, 9200, 10250, 11211, 27017],
    },
    "access_points": {
        "label": "Wi-Fi access points",
        "help": "Wireless access points and Wi-Fi controllers (UniFi, Aruba, Ruckus, Meraki, Omada, ...).",
        "ports": [80, 443, 22, 23, 8080, 8443, 8880, 8843, 4343, 6789, 8291, 8728, 7547, 2000, 10443, 8081],
    },
    "network": {
        "label": "Routers, switches & firewalls",
        "help": "Gateways, switches, firewalls and other network equipment.",
        "ports": [22, 23, 53, 80, 443, 179, 830, 4443, 4786, 7547, 8080, 8291, 8443, 8728, 8729, 10443, 2000],
    },
    "controllers": {
        "label": "Industrial controllers (PLC / RTU / HMI)",
        "help": "Devices speaking Modbus, S7, EtherNet/IP, DNP3, BACnet, OPC UA and other ICS protocols.",
        "ports": sorted(INDUSTRIAL_PORTS | {80, 443, 23, 21, 161}),
    },
    "cameras": {
        "label": "Cameras & recorders",
        "help": "IP cameras, NVRs and DVRs.",
        "ports": [554, 8554, 80, 443, 8000, 8080, 8443, 37777, 34567, 1935, 23],
    },
    "printers": {
        "label": "Printers",
        "help": "Network printers and multifunction devices.",
        "ports": [9100, 515, 631, 80, 443, 8080, 21, 23],
    },
    "workstations": {
        "label": "Workstations & PCs",
        "help": "Windows, Mac and Linux desktops and laptops (engineering stations, operator PCs).",
        "ports": [135, 139, 445, 3389, 5357, 7680, 5900, 22, 62078, 80, 443],
    },
}
TARGET_NAMES = tuple(TARGETS)


def options() -> list[dict]:
    """For the web console's "What to look for" choice."""
    return [{"value": k, "label": v["label"], "help": v["help"]} for k, v in TARGETS.items()]


def ports_for(target: str, profile_ports: list[int], profile: str) -> list[int]:
    """Ports to check: the target's short list replaces the Standard list; Thorough adds to it."""
    own = TARGETS[target]["ports"]
    if not own or profile == "all":
        return list(profile_ports)
    if profile == "standard":
        return list(own)
    return list(dict.fromkeys(list(own) + list(profile_ports)))


def _text(evidence: dict) -> str:
    parts = [evidence.get("vendor"), evidence.get("hostname"), evidence.get("netbios_name"),
             evidence.get("mdns_name")]
    for s in (evidence.get("services") or {}).values():
        parts += [s.get("product"), s.get("title"), s.get("server"), s.get("banner")]
    parts += list((evidence.get("banners") or {}).values())
    return " ".join(str(p) for p in parts if p).lower()


def _word(text: str, words) -> str | None:
    for w in words:
        if w in text:
            return w
    return None


def match(target: str, evidence: dict) -> str | None:
    """Why this device is a `target`, or None if nothing shows it is.

    `evidence`: {"ports": set[int], "services": {port: {...}}, "banners": {port: str},
                 "vendor", "hostname", "netbios_name", "mdns_name", "role"}.
    """
    if target == "all":
        return "every device"
    ports = set(evidence.get("ports") or ())
    text = _text(evidence)
    role = evidence.get("role")
    ics = ports & INDUSTRIAL_PORTS

    if target == "controllers":
        if ics:
            return f"industrial protocol port(s) open: {', '.join(map(str, sorted(ics)))}"
        w = _word(text, ICS_WORDS)
        return f"identified as industrial equipment ({w})" if w else None

    if ics:
        return None  # an ICS device is never reported as another kind

    if target == "access_points":
        if ports & (PRINTER_PORTS | CAMERA_PORTS) or _word(text, PRINTER_WORDS + CAMERA_WORDS):
            return None
        w = _word(text, AP_WORDS)
        return f"access point evidence: {w}" if w else None

    if target == "network":
        if role == "gateway":
            return "this network's default gateway"
        if ports & NETWORK_PORTS:
            return f"network-equipment port(s) open: {', '.join(map(str, sorted(ports & NETWORK_PORTS)))}"
        if _word(text, AP_WORDS):
            return None  # Wi-Fi gear has its own search
        w = _word(text, NETWORK_WORDS)
        return f"network equipment evidence: {w}" if w else None

    if target == "cameras":
        if ports & CAMERA_PORTS:
            return f"video streaming port(s) open: {', '.join(map(str, sorted(ports & CAMERA_PORTS)))}"
        w = _word(text, CAMERA_WORDS)
        return f"camera evidence: {w}" if w else None

    if target == "printers":
        if ports & PRINTER_PORTS:
            return f"printing port(s) open: {', '.join(map(str, sorted(ports & PRINTER_PORTS)))}"
        w = _word(text, PRINTER_WORDS)
        return f"printer evidence: {w}" if w else None

    # Servers and workstations: rule out the special-purpose kinds first.
    if (ports & (PRINTER_PORTS | CAMERA_PORTS) or _word(text, AP_WORDS + PRINTER_WORDS + CAMERA_WORDS)
            or role == "gateway"):
        return None

    if target == "servers":
        strong = ports & SERVER_PORTS
        if strong:
            return f"server port(s) open: {', '.join(map(str, sorted(strong)))}"
        if 22 in ports and ports & WEB_PORTS:
            return "remote login and web service open"
        w = _word(text, SERVER_WORDS)
        if w and ports - WORKSTATION_PORTS:
            return f"server software: {w}"
        return None

    if target == "workstations":
        if ports & SERVER_PORTS:
            return None
        w = _word(text, WORKSTATION_WORDS)
        if w:
            return f"named like a workstation ({w})"
        desk = ports & WORKSTATION_PORTS
        if desk and not ports & WEB_PORTS - {80, 443}:
            return f"desktop service port(s) open: {', '.join(map(str, sorted(desk)))}"
        return None

    raise ValueError(f"unknown target {target!r}")


def host_evidence(host, vendor: str | None = None) -> dict:
    """Evidence from a scanner.discover.Host."""
    return {"ports": set(host.open_ports), "services": host.services, "banners": host.banners,
            "vendor": vendor, "hostname": host.hostname, "netbios_name": host.netbios_name,
            "mdns_name": host.mdns_name, "role": host.role}
