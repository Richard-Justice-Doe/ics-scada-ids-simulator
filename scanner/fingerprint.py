"""
Identify what a device is and what software it runs, from what it reveals:

  * service banners and HTTP "Server" headers -> product + version + CPE names
    (CPE is the naming scheme NVD uses, so versions can be matched to CVEs)
  * the MySQL/MariaDB greeting -> database version
  * the network card's maker (MAC address prefix, IEEE OUI registry)
  * which services are open -> a plain-English guess at the device type

Pure parsing: nothing here touches the network.
"""
from __future__ import annotations

import re

_V = r"([0-9][\w.\-]*?)"  # version: starts with a digit, stops at space / ( / ;

# (regex, display name, key for built-in checks, [(cpe vendor, cpe product), ...])
PRODUCT_RULES = [
    (re.compile(r"SSH-[\d.]+-OpenSSH[_-]" + _V + r"(?:\s|$)", re.I), "OpenSSH", "openssh",
     [("openbsd", "openssh")]),
    (re.compile(r"SSH-[\d.]+-dropbear(?:[_-]" + _V + r")?(?:\s|$)", re.I), "Dropbear SSH", "dropbear",
     [("matt_johnston", "dropbear_ssh_server"), ("dropbear_ssh_project", "dropbear_ssh")]),
    (re.compile(r"vsFTPd " + _V + r"(?:\)|\s|$)", re.I), "vsftpd", "vsftpd",
     [("beasts", "vsftpd"), ("vsftpd_project", "vsftpd")]),
    (re.compile(r"ProFTPD " + _V + r"(?:\s|$)", re.I), "ProFTPD", "proftpd", [("proftpd", "proftpd")]),
    (re.compile(r"FileZilla Server(?: version)? " + _V + r"(?:\s|$)", re.I), "FileZilla Server", "filezilla",
     [("filezilla-project", "filezilla_server")]),
    (re.compile(r"Pure-FTPd", re.I), "Pure-FTPd", "pureftpd", [("pureftpd", "pure-ftpd")]),
    (re.compile(r"Exim " + _V + r"(?:\s|$)", re.I), "Exim", "exim", [("exim", "exim")]),
    (re.compile(r"Postfix", re.I), "Postfix", "postfix", [("postfix", "postfix")]),
    (re.compile(r"Apache(?:/" + _V + r")?(?:\s|$)"), "Apache HTTP Server", "apache_httpd",
     [("apache", "http_server")]),
    (re.compile(r"nginx(?:/" + _V + r")?(?:\s|$)", re.I), "nginx", "nginx", [("f5", "nginx"), ("nginx", "nginx")]),
    (re.compile(r"Microsoft-IIS(?:/" + _V + r")?(?:\s|$)"), "Microsoft IIS", "iis",
     [("microsoft", "internet_information_services")]),
    (re.compile(r"lighttpd(?:/" + _V + r")?(?:\s|$)", re.I), "lighttpd", "lighttpd", [("lighttpd", "lighttpd")]),
    (re.compile(r"GoAhead-(?:Webs|http)(?:/" + _V + r")?(?:\s|$)", re.I), "GoAhead web server", "goahead",
     [("embedthis", "goahead")]),
    (re.compile(r"Boa/" + _V + r"(?:\s|$)", re.I), "Boa web server", "boa", [("boa", "boa")]),
    (re.compile(r"Microsoft-HTTPAPI(?:/" + _V + r")?(?:\s|$)"), "Microsoft HTTP API (Windows)", "httpapi", []),
]


def identify(text: str | None) -> dict | None:
    """Product, version and CPE names from a banner or Server header."""
    if not text:
        return None
    for rx, name, key, cpes in PRODUCT_RULES:
        found = rx.search(text)
        if not found:
            continue
        version = next((g for g in found.groups() if g), None)
        if version:
            version = version.rstrip(".-")
        return {
            "product": name,
            "product_key": key,
            "version": version,
            "cpes": [f"cpe:2.3:a:{v}:{p}:{version}" for v, p in cpes] if version else [],
        }
    return None


def parse_mysql_greeting(raw: bytes) -> dict | None:
    """MySQL/MariaDB send their version in the first packet after connect."""
    if len(raw) < 6 or raw[4] != 0x0A:  # protocol version 10
        return None
    text = raw[5:].split(b"\0", 1)[0].decode("latin-1", "replace")
    if "mariadb" in text.lower():
        found = re.search(r"(\d+\.\d+\.\d+)-MariaDB", text, re.I)
        version = found.group(1) if found else None
        name, key, cpe = "MariaDB", "mariadb", ("mariadb", "mariadb")
    else:
        found = re.match(r"(\d+\.\d+\.\d+)", text)
        version = found.group(1) if found else None
        name, key, cpe = "MySQL", "mysql", ("oracle", "mysql")
    return {"banner": f"{name} {text}", "product": name, "product_key": key, "version": version,
            "cpes": [f"cpe:2.3:a:{cpe[0]}:{cpe[1]}:{version}"] if version else []}


def parse_http(raw: bytes) -> dict | None:
    """Status line and the headers that matter from an HTTP response."""
    text = raw.decode("latin-1", "replace")
    if not text.startswith("HTTP/"):
        return None
    head = text.split("\r\n\r\n", 1)[0]
    lines = head.split("\r\n")
    headers = {}
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()
    return {
        "status": lines[0][:80],
        "server": headers.get("server", "")[:120],
        "auth": headers.get("www-authenticate", "").split(" ", 1)[0][:20],
        "powered_by": headers.get("x-powered-by", "")[:80],
    }


def mac_vendor(mac: str | None, oui: dict | None) -> str | None:
    """Maker of the network card, from the IEEE OUI registry."""
    if not mac:
        return None
    try:
        first = int(mac.split(":")[0], 16)
    except ValueError:
        return None
    if first & 0x02:
        return "Locally administered (virtual machine, container or randomized MAC)"
    if oui:
        return oui.get(mac.replace(":", "").replace("-", "").upper()[:6])
    return None


INDUSTRIAL_PORTS = frozenset({502, 102, 20000, 44818, 47808, 1911, 4840, 2404, 789,
                              1962, 20547, 2455, 9600, 18245, 5007})


def guess_type(ports: set[int], services: dict) -> str:
    """A plain-English guess from which services are open."""
    products = " ".join(str(s.get("product") or "") for s in services.values())
    if ports & INDUSTRIAL_PORTS:
        return "Industrial controller / ICS device"
    if ports & {9100, 515, 631}:
        return "Printer"
    if 554 in ports:
        return "Camera / video device"
    if 5555 in ports:
        return "Android device"
    if 3389 in ports or {135, 445} <= ports or "Microsoft" in products:
        return "Windows computer or server"
    if ports & {2375, 6443, 10250}:
        return "Container / Kubernetes host"
    if ports & {1433, 3306, 5432, 1521, 27017, 6379, 9200, 11211}:
        return "Server (database)"
    if ports & {53, 8291, 7547, 4786}:
        return "Network equipment (router / switch / gateway)"
    if ports == {22}:
        return "Linux/Unix host or network device"
    if ports & {80, 443, 8080, 8443, 8000, 8888}:
        return "Web-managed device"
    if ports:
        return "Networked device"
    return "Device (no common services open)"
