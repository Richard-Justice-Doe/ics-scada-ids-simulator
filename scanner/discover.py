"""
Device discovery and service identification for the assessment scanner.

Phase 1 - find every device in the authorized scope:
  * ICMP echo ("ping") using an unprivileged ping socket when the OS allows it;
  * a quick TCP connect to a couple of common ports (an answer, even a refusal,
    proves a device is there);
  * the operating system's ARP table: on the local network, any device that
    answered an ARP request shows up here with its MAC address, even if its
    firewall drops every ping and connection.

Phase 2 - examine each device found:
  * TCP connect to the profile's ports, one connection at a time per device;
  * read what services announce (SSH/FTP/SMTP/MySQL banners), send a plain
    HTTP "HEAD /" to web ports to read the Server header and TLS version;
  * read-only Modbus identification on port 502.
  Nothing is ever written to a device and no login is attempted.

Everything is checked against the Scope before any packet is sent.
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from time import sleep

from scanner.fingerprint import identify, parse_http, parse_mysql_greeting
from shared.scope import Scope

log = logging.getLogger("scanner.discover")

# ------------------------------------------------------------------ ports
ICS_PORTS = {
    502: "Modbus/TCP",
    102: "Siemens S7comm (ISO-TSAP)",
    20000: "DNP3",
    44818: "EtherNet/IP (CIP)",
    47808: "BACnet/IP",
    1911: "Niagara Fox",
    4840: "OPC UA",
    2404: "IEC 60870-5-104",
    789: "Red Lion Crimson",
    1962: "Phoenix Contact PC WORX",
    20547: "ProConOS",
    2455: "CODESYS",
    9600: "OMRON FINS",
    18245: "GE SRTP",
    5007: "Mitsubishi MELSEC",
}

STANDARD_IT_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    135: "Microsoft RPC", 139: "NetBIOS", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    515: "LPD printing", 554: "RTSP video", 631: "IPP printing", 1433: "Microsoft SQL Server",
    1883: "MQTT", 2375: "Docker API", 3306: "MySQL/MariaDB", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM (HTTP)", 6379: "Redis", 8000: "HTTP-alt", 8080: "HTTP-alt",
    8443: "HTTPS-alt", 9100: "Raw printing (JetDirect)", 9200: "Elasticsearch", 27017: "MongoDB",
}

THOROUGH_EXTRA_PORTS = {
    79: "Finger", 88: "Kerberos", 111: "rpcbind", 113: "Ident", 119: "NNTP", 179: "BGP",
    427: "SLP", 465: "SMTPS", 548: "AFP", 587: "SMTP submission", 593: "RPC over HTTP",
    636: "LDAPS", 873: "rsync", 902: "VMware", 990: "FTPS", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS proxy", 1194: "OpenVPN", 1521: "Oracle DB", 1723: "PPTP VPN", 2049: "NFS",
    2181: "ZooKeeper", 2222: "SSH-alt", 3000: "HTTP-alt", 3128: "HTTP proxy", 4369: "Erlang EPMD",
    4443: "HTTPS-alt", 4786: "Cisco Smart Install", 5000: "HTTP-alt", 5001: "HTTP-alt",
    5060: "SIP", 5555: "Android Debug Bridge", 5601: "Kibana", 5672: "AMQP", 5800: "VNC (web)",
    5901: "VNC :1", 5986: "WinRM (HTTPS)", 6000: "X11", 6443: "Kubernetes API", 7001: "WebLogic",
    7547: "TR-069 (CWMP)", 8001: "HTTP-alt", 8008: "HTTP-alt", 8081: "HTTP-alt", 8086: "InfluxDB",
    8088: "HTTP-alt", 8181: "HTTP-alt", 8291: "MikroTik Winbox", 8888: "HTTP-alt", 9000: "HTTP-alt",
    9090: "HTTP-alt", 9443: "HTTPS-alt", 9999: "HTTP-alt", 10000: "Webmin", 10250: "Kubelet",
    11211: "Memcached", 15672: "RabbitMQ management",
}

SERVICE_NAMES = {**ICS_PORTS, **STANDARD_IT_PORTS, **THOROUGH_EXTRA_PORTS}

# Probe order: most informative first.
_FIRST = [502, 80, 443, 22, 445, 3389, 102, 44818, 20000, 23, 21, 8080, 5900]
PROFILES = {
    "standard": list(dict.fromkeys(_FIRST + list(ICS_PORTS) + list(STANDARD_IT_PORTS))),
    "thorough": list(dict.fromkeys(_FIRST + list(ICS_PORTS) + list(STANDARD_IT_PORTS)
                                   + list(THOROUGH_EXTRA_PORTS))),
}
DEFAULT_PORTS = {p: SERVICE_NAMES[p] for p in PROFILES["standard"]}

# Quick "is anything there?" probes for phase 1.
LIVENESS_PORTS = {"standard": (80, 445), "thorough": (80, 443, 22, 445, 3389, 502)}

BANNER_PORTS = frozenset({21, 22, 23, 25, 110, 143, 587, 2222, 3306, 5900, 5901})
HTTP_PORTS = frozenset({80, 3000, 5000, 5001, 5985, 8000, 8001, 8008, 8080, 8081, 8088, 8181,
                        8888, 9000, 9090, 9999, 10000})
HTTPS_PORTS = frozenset({443, 4443, 5986, 6443, 8443, 9443, 10250})
MODBUS_PORT = 502

# In the standard profile, a device that answered ping/ARP but not one of
# its first N ports is treated as fully firewalled (thorough checks them all).
FILTERED_AFTER = 12

DEVICE_ID_OBJECTS = {
    0: "VendorName", 1: "ProductCode", 2: "MajorMinorRevision", 3: "VendorUrl",
    4: "ProductName", 5: "ModelName", 6: "UserApplicationName",
}


@dataclass
class Host:
    ip: str
    open_ports: dict[int, str] = field(default_factory=dict)
    banners: dict[int, str] = field(default_factory=dict)
    services: dict[int, dict] = field(default_factory=dict)
    modbus: dict = field(default_factory=dict)
    mac: str | None = None
    hostname: str | None = None
    found_by: list[str] = field(default_factory=list)
    answered: bool = False   # any TCP answer (open or refused) in phase 2


# --------------------------------------------------------------- helpers
def _clean_banner(raw: bytes) -> str:
    text = raw.decode("latin-1", errors="replace")
    printable = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(printable.split())[:160]


def _recv_head(sock, limit: int = 4096) -> bytes:
    data = b""
    while len(data) < limit and b"\r\n\r\n" not in data:
        chunk = sock.recv(1024)
        if not chunk:
            break
        data += chunk
    return data


def _interrogate(sock: socket.socket, ip: str, port: int, timeout: float) -> dict:
    """Learn what an open port runs. Reads greetings; for web ports sends one HEAD request."""
    sock.settimeout(min(timeout, 2.0))
    if port in BANNER_PORTS:
        raw = sock.recv(512)
        if port == 3306:
            return parse_mysql_greeting(raw) or {"banner": _clean_banner(raw)}
        info = {"banner": _clean_banner(raw)}
        info.update(identify(info["banner"]) or {})
        return info
    if port in HTTP_PORTS or port in HTTPS_PORTS:
        conn, info = sock, {}
        if port in HTTPS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:  # also talk to old devices, so outdated TLS can be reported
                ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except (ValueError, ssl.SSLError):
                pass
            conn = ctx.wrap_socket(sock)
            info["tls"] = conn.version()
        conn.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: ics-assessment-scanner\r\n"
                     "Connection: close\r\n\r\n".encode())
        http = parse_http(_recv_head(conn))
        if http:
            info["http"] = http
            if http["server"]:
                info["banner"] = f"Server: {http['server']}"
                info.update(identify(http["server"]) or {})
        return info
    return {}


def _probe(ip: str, port: int, timeout: float, interrogate: bool = True) -> tuple[str, dict]:
    """TCP connect. Returns ("open"|"closed"|"silent", service info)."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except ConnectionRefusedError:
        return "closed", {}
    except OSError:
        return "silent", {}
    with sock:
        info = {}
        if interrogate:
            try:
                info = _interrogate(sock, ip, port, timeout)
            except (OSError, ssl.SSLError, ValueError):
                info = {}
    return "open", info


def ping(ip: str, timeout: float) -> bool | None:
    """ICMP echo via an unprivileged ping socket. None if the OS does not allow it."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except (OSError, AttributeError):
        return None
    with sock:
        sock.settimeout(timeout)
        try:
            # Type 8 echo request; the kernel fills in the identifier and checksum.
            sock.sendto(b"\x08\x00\x00\x00\x00\x00\x00\x01ics-scan", (ip, 0))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                data, addr = sock.recvfrom(512)
                if addr[0] == ip and data and data[0] == 0:  # echo reply
                    return True
        except OSError:
            return False
    return False


def arp_table(path: str = "/proc/net/arp") -> dict[str, str]:
    """IP -> MAC for complete entries in the OS neighbour table (Linux)."""
    try:
        with open(path, encoding="ascii", errors="replace") as handle:
            lines = handle.read().splitlines()[1:]
    except OSError:
        return {}
    table = {}
    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            complete = int(parts[2], 16) & 0x2
        except ValueError:
            continue
        if complete and parts[3] != "00:00:00:00:00:00":
            table[parts[0]] = parts[3].lower()
    return table


def reverse_dns(ips: list[str], timeout: float = 2.0) -> dict[str, str]:
    names: dict[str, str] = {}

    def lookup(ip):
        try:
            names[ip] = socket.gethostbyaddr(ip)[0]
        except (OSError, UnicodeError):
            pass

    threads = [threading.Thread(target=lookup, args=(ip,), daemon=True) for ip in ips]
    for t in threads:
        t.start()
    deadline = time.monotonic() + timeout
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))
    return dict(names)


def check_alive(ip: str, timeout: float, liveness_ports=LIVENESS_PORTS["standard"]) -> list[str]:
    """Phase 1: how (if at all) the address showed signs of life."""
    reasons = []
    if ping(ip, timeout):
        reasons.append("ping")
    for port in liveness_ports:
        state, _ = _probe(ip, port, timeout, interrogate=False)
        if state != "silent":
            reasons.append("tcp")
            break
    return reasons


def scan_host(ip: str, ports: list[int], timeout: float, skip_after: int = FILTERED_AFTER) -> Host:
    """Phase 2: probe ports one at a time and identify what answers.

    If the first `skip_after` probes get no answer at all, the device is
    treated as firewalled and the rest are skipped (0 = probe every port).
    """
    host = Host(ip=ip)
    for i, port in enumerate(ports):
        state, info = _probe(ip, port, timeout)
        if state == "open":
            host.answered = True
            host.open_ports[port] = SERVICE_NAMES.get(port, "unknown")
            service = {"service": host.open_ports[port], **info}
            host.services[port] = service
            if info.get("banner"):
                host.banners[port] = info["banner"]
        elif state == "closed":
            host.answered = True
        elif not host.answered and skip_after and i + 1 >= skip_after:
            break
    return host


def _run_parallel(items, fn, workers: int, host_delay: float, label: str) -> list:
    """Run fn over items with bounded concurrency, logging live progress."""
    results, lock, finished = [], threading.Lock(), [0]
    total = len(items)
    step = max(1, total // 50)
    log.info("Progress: 0/%d", total)

    def on_done(future):
        value = future.result()
        with lock:
            finished[0] += 1
            results.append(value)
            if finished[0] % step == 0 or finished[0] == total:
                log.info("Progress: %d/%d", finished[0], total)

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for item in items:
            pool.submit(fn, item).add_done_callback(on_done)
            if host_delay:
                sleep(host_delay)
    return results


def discover(
    scope: Scope,
    *,
    ports: list[int] | None = None,
    timeout: float = 1.5,
    workers: int = 16,
    host_delay: float = 0.0,
    probe_modbus_devices: bool = True,
    skip_silent: bool = True,
    profile: str = "standard",
) -> list[Host]:
    """Find every device in scope and identify its services. Returns all live devices."""
    if profile not in PROFILES:
        raise ValueError(f"profile must be one of {sorted(PROFILES)}")
    targets = [str(ip) for ip in scope.hosts() if scope.contains(ip)]
    scan_ports = ports if ports is not None else PROFILES[profile]

    # ---- Phase 1: who is there?
    if skip_silent:
        log.info("Stage: Finding devices (%d addresses)", len(targets))
        quick = min(timeout, 1.0)
        found = dict(_run_parallel(
            targets, lambda ip: (ip, check_alive(ip, quick, LIVENESS_PORTS[profile])),
            workers, host_delay, "addresses"))
        alive = {ip: reasons for ip, reasons in found.items() if reasons}
        target_set = set(targets)
        neighbours = arp_table()
        for ip in neighbours:
            if ip in target_set:
                alive.setdefault(ip, [])
                if "arp" not in alive[ip]:
                    alive[ip].append("arp")
    else:  # --probe-silent: treat every address as a possible device
        neighbours = arp_table()
        alive = {ip: [] for ip in targets}
    log.info("Found %d live device(s) out of %d addresses", len(alive), len(targets))

    # ---- Phase 2: what runs on each device?
    live = sorted(alive, key=ipaddress.ip_address)
    skip_after = 0 if (profile == "thorough" or not skip_silent) else FILTERED_AFTER
    log.info("Stage: Checking services on %d device(s) (%d ports each)", len(live), len(scan_ports))
    hosts = _run_parallel(live, lambda ip: scan_host(ip, scan_ports, timeout, skip_after),
                          workers, host_delay, "devices")
    neighbours.update(arp_table())  # phase 2 traffic can add entries
    names = reverse_dns([h.ip for h in hosts])
    keep = []
    for host in hosts:
        host.found_by = list(alive.get(host.ip, []))
        if host.answered and "tcp" not in host.found_by:
            host.found_by.append("tcp")
        host.mac = neighbours.get(host.ip)
        host.hostname = names.get(host.ip)
        if not skip_silent and not host.answered and not host.mac:
            continue  # --probe-silent: nothing there after all
        keep.append(host)
        if host.open_ports:
            log.info("%s: %s", host.ip, ", ".join(f"{p}/{n}" for p, n in sorted(host.open_ports.items())))

    if probe_modbus_devices:
        for host in keep:
            if MODBUS_PORT in host.open_ports:
                scope.require(host.ip)
                host.modbus = probe_modbus(host.ip, timeout=timeout)
    keep.sort(key=lambda h: ipaddress.ip_address(h.ip))
    return keep


def normalize_identity(information: dict) -> dict[str, str]:
    out = {}
    for key, value in information.items():
        name = DEVICE_ID_OBJECTS.get(key, str(key)) if isinstance(key, int) else str(key)
        out[name] = value.decode("latin-1", errors="replace") if isinstance(value, bytes) else str(value)
    return out


def probe_modbus(ip: str, *, port: int = MODBUS_PORT, timeout: float = 2.0) -> dict:
    """Read-only Modbus interrogation. Never writes to the device."""
    info: dict = {"reachable": True, "identity": {}, "unauth_read": False}
    try:
        from pymodbus.client import ModbusTcpClient
    except ImportError:
        log.warning("pymodbus not installed; skipping Modbus probe for %s", ip)
        info["reachable"] = False
        return info

    client = ModbusTcpClient(ip, port=port, timeout=timeout)
    try:
        if not client.connect():
            info["reachable"] = False
            return info
        try:
            rdi = client.read_device_information()
            if not rdi.isError():
                info["identity"] = normalize_identity(getattr(rdi, "information", {}) or {})
        except Exception as exc:  # noqa: BLE001 - a probe must not crash the scan
            log.debug("device-id read failed on %s: %s", ip, exc)
        try:
            rr = client.read_holding_registers(address=0, count=1, slave=1)
            info["unauth_read"] = not rr.isError()
        except Exception as exc:  # noqa: BLE001
            log.debug("holding-register read failed on %s: %s", ip, exc)
    finally:
        client.close()
    return info
