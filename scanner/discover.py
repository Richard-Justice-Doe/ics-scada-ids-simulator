"""
Device discovery and service identification for the assessment scanner.

Phase 1 - find every device in the authorized scope:
  * on a network this machine is directly connected to: an ARP sweep. Each
    address gets one ping (or a UDP datagram when ping is not allowed), which
    makes the operating system ask "who has this address?" on the wire. Every
    device that is switched on answers that question, even when its firewall
    drops everything else; the answers are read from the OS neighbour table
    (/proc/net/arp). A /24 takes a couple of seconds.
  * on routed networks (reached through a router, so no ARP): ping plus a
    TCP connect to a few common ports (an answer, even a refusal, proves a
    device is there).
  * this machine's own addresses are always included.

Phase 2 - examine each device found:
  * TCP connect scan of the profile's ports ("all" = every port 1-65535).
    Many devices are checked in parallel with non-blocking sockets, but never
    more than `per_host` connections to one device at a time;
  * read what open services announce (SSH/FTP/SMTP/MySQL banners, any greeting
    on unknown ports), send a plain HTTP "GET /" to web ports to read the
    Server header, page title and TLS version;
  * read-only Modbus identification on port 502;
  * device names: reverse DNS, the Windows NetBIOS name and the mDNS/Bonjour
    name.
  Nothing is ever written to a device and no login is attempted.

Everything is checked against the Scope before any packet is sent.
"""
from __future__ import annotations

import errno
import ipaddress
import logging
import re
import select
import socket
import ssl
import struct
import threading
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from scanner import winnet
from scanner.fingerprint import identify, parse_http, parse_mysql_greeting
from scanner.localnet import default_gateway, local_addresses, local_networks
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
_STANDARD = list(dict.fromkeys(_FIRST + list(ICS_PORTS) + list(STANDARD_IT_PORTS)))
_THOROUGH = list(dict.fromkeys(_STANDARD + list(THOROUGH_EXTRA_PORTS)))
PROFILES = {
    "standard": _STANDARD,
    "thorough": _THOROUGH,
    # Every TCP port, best-known first so the progress bar shows useful results early.
    "all": list(dict.fromkeys(_THOROUGH + list(range(1, 65536)))),
}
DEFAULT_PORTS = {p: SERVICE_NAMES[p] for p in PROFILES["standard"]}

# Quick "is anything there?" probes for devices behind a router (no ARP).
LIVENESS_PORTS = (80, 443, 22, 445, 3389, 502)

BANNER_PORTS = frozenset({21, 22, 23, 25, 110, 143, 587, 2222, 3306, 5900, 5901})
HTTP_PORTS = frozenset({80, 3000, 5000, 5001, 5985, 8000, 8001, 8008, 8080, 8081, 8088, 8181,
                        8888, 9000, 9090, 9999, 10000, 15672})
HTTPS_PORTS = frozenset({443, 4443, 5986, 6443, 8443, 9443, 10250})
MODBUS_PORT = 502

DEVICE_ID_OBJECTS = {
    0: "VendorName", 1: "ProductCode", 2: "MajorMinorRevision", 3: "VendorUrl",
    4: "ProductName", 5: "ModelName", 6: "UserApplicationName",
}

# ARP sweep pacing: the kernel keeps ~1024 neighbour entries, and an address
# with nothing behind it stays "incomplete" for ~3 s. 256 new addresses per
# second keeps the table from overflowing (which would hide real devices).
ARP_CHUNK = 256
ARP_CHUNK_SECONDS = 1.0


@dataclass
class Host:
    ip: str
    open_ports: dict[int, str] = field(default_factory=dict)
    banners: dict[int, str] = field(default_factory=dict)
    services: dict[int, dict] = field(default_factory=dict)
    modbus: dict = field(default_factory=dict)
    mac: str | None = None
    hostname: str | None = None        # reverse DNS
    netbios_name: str | None = None    # Windows / Samba computer name
    mdns_name: str | None = None       # Bonjour / Avahi name (printers, Macs, Linux, IoT)
    role: str | None = None            # "gateway" | "self"
    found_by: list[str] = field(default_factory=list)
    answered: bool = False   # any TCP answer (open or refused) in phase 2
    ports_checked: int = 0


# ---------------------------------------------------------------- progress
class _Progress:
    """Logs "Progress: done/total" lines (read by the web console), at most ~100 per stage."""

    def __init__(self, total: int):
        self.total = max(0, total)
        self.done = 0
        self._lock = threading.Lock()
        self._step = max(1, self.total // 100)
        self._next = self._step
        self._last = time.monotonic()
        log.info("Progress: 0/%d", self.total)

    def add(self, n: int = 1) -> None:
        with self._lock:
            self.done = min(self.total, self.done + n)
            now = time.monotonic()
            if self.done >= self._next or self.done == self.total or now - self._last >= 2.0:
                log.info("Progress: %d/%d", self.done, self.total)
                self._next = self.done + self._step
                self._last = now


# ------------------------------------------------------- parallel connects
_IN_PROGRESS = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN, errno.EALREADY, 10035, 10036}
_REFUSED = {errno.ECONNREFUSED, errno.ECONNRESET, 10061, 10054}
_OUT_OF_FILES = {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, 10024, 10055}


def _classify(err: int) -> str:
    if err == 0:
        return "open"
    if err in _REFUSED:
        return "closed"  # the device answered "nothing here": it exists
    return "silent"      # timeout, unreachable, filtered


class _Poller:
    """Waits for connects to finish: epoll on Linux, select() elsewhere.

    Windows reports a failed connect as "exceptional", not "writable", so the
    select() fallback watches both.
    """

    def __init__(self):
        self._epoll = select.epoll() if hasattr(select, "epoll") else None
        self._socks: dict[int, socket.socket] = {}

    @property
    def limit(self) -> int:
        return 1 << 20 if self._epoll else 500  # select() is capped at 512 sockets on Windows

    def add(self, sock: socket.socket) -> None:
        fd = sock.fileno()
        self._socks[fd] = sock
        if self._epoll:
            self._epoll.register(fd, select.EPOLLOUT | select.EPOLLERR | select.EPOLLHUP)

    def remove(self, sock: socket.socket) -> None:
        fd = sock.fileno()
        self._socks.pop(fd, None)
        if self._epoll:
            try:
                self._epoll.unregister(fd)
            except OSError:
                pass

    def wait(self, timeout: float) -> list[socket.socket]:
        if not self._socks:
            time.sleep(timeout)
            return []
        if self._epoll:
            return [self._socks[fd] for fd, _ in self._epoll.poll(timeout) if fd in self._socks]
        socks = list(self._socks.values())
        _, writable, failed = select.select([], socks, socks, timeout)
        return list(dict.fromkeys(writable + failed))

    def close(self) -> None:
        if self._epoll:
            self._epoll.close()


def _self_connected(sock: socket.socket) -> bool:
    """TCP "simultaneous open": a connect to one's own address whose source port equals the target port."""
    try:
        return sock.getsockname() == sock.getpeername()
    except OSError:
        return False


# Adaptive timing (like nmap): once a device has answered a few times, wait
# at most ADAPT_FACTOR x its slowest answer (never under ADAPT_MIN seconds)
# instead of the full timeout, so ports a firewall silently drops cost a
# fraction of a second each.
ADAPT_AFTER = 1
ADAPT_FACTOR = 5.0
ADAPT_MIN = 0.25
# When nearly every probe to a device is silently dropped, a firewall is
# eating them before they reach the device: allow more at once.
DROP_BOOST_AFTER = 64
DROP_BOOST_RATIO = 0.9
DROP_BOOST = 8


def connect_scan(jobs: dict[str, list[int]], *, timeout: float, parallel: int = 512, per_host: int = 64,
                 on_result=None, should_continue=None) -> dict[str, dict[int, str]]:
    """TCP connect to every (address, port) in `jobs`, many at once.

    Returns {ip: {port: "open" | "closed" | "silent"}}. At most `parallel`
    connections are in flight overall and at most `per_host` to one device
    (x DROP_BOOST for a device whose firewall drops almost everything).
    `on_result(ip, port, state)` is called for each answer;
    `should_continue(ip)` returning False drops that device's remaining ports.
    """
    poller = _Poller()
    parallel = max(1, min(parallel, poller.limit))
    per_host = max(1, per_host or parallel)
    pending = {ip: deque(ports) for ip, ports in jobs.items() if ports}
    order = deque(pending)
    results: dict[str, dict[int, str]] = {ip: {} for ip in jobs}
    inflight: dict[socket.socket, tuple[str, int, float, float]] = {}  # ip, port, started, deadline
    busy: Counter = Counter()
    answers: Counter = Counter()   # open/closed answers per device
    silent: Counter = Counter()
    slowest: dict[str, float] = {}

    def wait_for(ip: str) -> float:
        if answers[ip] >= ADAPT_AFTER:
            return min(timeout, max(ADAPT_MIN, ADAPT_FACTOR * slowest.get(ip, 0.0)))
        return timeout

    def cap(ip: str) -> int:
        done = answers[ip] + silent[ip]
        if done >= DROP_BOOST_AFTER and silent[ip] >= DROP_BOOST_RATIO * done:
            return per_host * DROP_BOOST
        return per_host

    def record(ip: str, port: int, state: str, elapsed: float = 0.0) -> None:
        results[ip][port] = state
        if state == "silent":
            silent[ip] += 1
        else:
            answers[ip] += 1
            slowest[ip] = max(slowest.get(ip, 0.0), elapsed)
        if on_result:
            on_result(ip, port, state)

    def finish(sock: socket.socket, state: str) -> None:
        if state == "open" and _self_connected(sock):
            state = "closed"  # scanning our own address: the OS joined the socket to itself
        ip, port, started, _ = inflight.pop(sock)
        poller.remove(sock)
        sock.close()
        busy[ip] -= 1
        record(ip, port, state, time.monotonic() - started)

    def start(ip: str, port: int) -> bool:
        """Begin one connect. False if the OS ran out of sockets (retry later)."""
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
        except OSError as exc:
            if exc.errno in _OUT_OF_FILES:
                return False
            record(ip, port, "silent")
            return True
        winnet.fast_refusal(sock)
        sock.setblocking(False)
        try:
            err = sock.connect_ex((ip, port))
            if err == 0 and _self_connected(sock):
                err = errno.ECONNREFUSED
        except OSError as exc:  # e.g. invalid address
            err = exc.errno or errno.EHOSTUNREACH
        if err in _IN_PROGRESS:
            poller.add(sock)
            now = time.monotonic()
            inflight[sock] = (ip, port, now, now + wait_for(ip))
            busy[ip] += 1
            return True
        sock.close()
        if err in _OUT_OF_FILES:
            return False
        record(ip, port, _classify(err))
        return True

    try:
        while order or inflight:
            # Launch as many connects as the limits allow, round-robin over devices.
            skipped = 0
            while order and len(inflight) < parallel and skipped < len(order):
                ip = order.popleft()
                if should_continue is not None and not should_continue(ip):
                    pending.pop(ip, None)
                    continue
                if busy[ip] >= cap(ip):
                    order.append(ip)
                    skipped += 1
                    continue
                skipped = 0
                port = pending[ip].popleft()
                if not start(ip, port):
                    pending[ip].appendleft(port)
                    order.appendleft(ip)
                    parallel = max(16, len(inflight))  # back off to what the OS allows
                    break
                if pending[ip]:
                    order.append(ip)
                else:
                    del pending[ip]

            if not inflight:
                if order:
                    time.sleep(0.01)  # nothing in flight yet more to do: out of sockets, retry shortly
                continue
            now = time.monotonic()
            soonest = min(deadline for *_, deadline in inflight.values())
            for sock in poller.wait(max(0.0, min(0.25, soonest - now))):
                if sock in inflight:
                    try:
                        err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    except OSError as exc:
                        err = exc.errno or errno.EHOSTUNREACH
                    finish(sock, _classify(err))
            now = time.monotonic()
            for sock in [s for s, (*_, deadline) in inflight.items() if deadline <= now]:
                finish(sock, "silent")
    finally:
        for sock in list(inflight):
            poller.remove(sock)
            sock.close()
        poller.close()
    return results


# --------------------------------------------------------------- helpers
def _clean_banner(raw: bytes) -> str:
    text = raw.decode("latin-1", errors="replace")
    printable = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(printable.split())[:160]


def _recv_upto(sock, limit: int = 32768) -> bytes:
    """Read until the peer closes, `limit` bytes, or the socket timeout. Never raises on timeout."""
    data = b""
    try:
        while len(data) < limit:
            chunk = sock.recv(min(8192, limit - len(data)))
            if not chunk:
                break
            data += chunk
    except (socket.timeout, OSError, ssl.SSLError):
        pass
    return data


_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title", re.I | re.S)


def _html_title(raw: bytes) -> str | None:
    body = raw.split(b"\r\n\r\n", 1)[-1]
    found = _TITLE_RE.search(body)
    if not found:
        return None
    title = _clean_banner(found.group(1))
    return title[:100] or None


def _service_from_banner(banner: str) -> str | None:
    """Name a service on an unusual port from its greeting."""
    b = banner.upper()
    if b.startswith("SSH-"):
        return "SSH"
    if b.startswith("HTTP/"):
        return "HTTP"
    if b.startswith("220") and "FTP" in b:
        return "FTP"
    if b.startswith("220") and ("SMTP" in b or "ESMTP" in b or "MAIL" in b):
        return "SMTP"
    if b.startswith("+OK"):
        return "POP3"
    if b.startswith("* OK"):
        return "IMAP"
    if b.startswith("RFB "):
        return "VNC"
    if "MYSQL" in b or "MARIADB" in b:
        return "MySQL/MariaDB"
    return None


def service_name(port: int) -> str:
    if port in SERVICE_NAMES:
        return SERVICE_NAMES[port]
    try:
        return socket.getservbyport(port, "tcp").upper()
    except (OSError, OverflowError):
        return f"TCP {port}"


def _http_exchange(conn, ip: str, info: dict) -> None:
    conn.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: ics-assessment-scanner\r\n"
                 "Accept: text/html\r\nConnection: close\r\n\r\n".encode())
    raw = _recv_upto(conn)
    http = parse_http(raw)
    if http:
        info["http"] = http
        title = _html_title(raw)
        if title:
            info["title"] = title
        if http["server"]:
            info["banner"] = f"Server: {http['server']}"
            info.update(identify(http["server"]) or {})


def _interrogate(sock: socket.socket, ip: str, port: int, timeout: float) -> dict:
    """Learn what an open port runs. Reads greetings; for web ports sends one GET request."""
    sock.settimeout(min(timeout, 2.0))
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
        _http_exchange(conn, ip, info)
        return info
    # Everything else: listen for a greeting (most services announce themselves).
    try:
        raw = sock.recv(512)
    except (socket.timeout, OSError):
        raw = b""
    if not raw:
        return {}
    if port == 3306 or raw[3:5] == b"\x00\x0a":  # MySQL greeting: sequence 0, protocol 10
        parsed = parse_mysql_greeting(raw)
        if parsed:
            return parsed
    info = {"banner": _clean_banner(raw)}
    info.update(identify(info["banner"]) or {})
    guessed = _service_from_banner(info["banner"])
    if guessed and port not in SERVICE_NAMES:
        info["service"] = guessed
    return info


def _probe(ip: str, port: int, timeout: float, interrogate: bool = True) -> tuple[str, dict]:
    """TCP connect. Returns ("open"|"closed"|"silent", service info)."""
    try:
        sock = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return "silent", {}
    winnet.fast_refusal(sock)  # Windows: report a refusal at once, not after ~2 s of retries
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
    except ConnectionRefusedError:
        sock.close()
        return "closed", {}
    except OSError:
        sock.close()
        return "silent", {}
    with sock:
        info = {}
        if interrogate:
            try:
                info = _interrogate(sock, ip, port, timeout)
            except (OSError, ssl.SSLError, ValueError):
                info = {}
    return "open", info


_PING_PACKET = b"\x08\x00\x00\x00\x00\x00\x00\x01ics-scan"


def _ping_socket() -> socket.socket | None:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except (OSError, AttributeError):
        return None
    sock.setblocking(False)
    return sock


def ping(ip: str, timeout: float) -> bool | None:
    """ICMP echo via an unprivileged ping socket. None if the OS does not allow it."""
    if winnet.ping_available():
        return winnet.ping_one(ip, timeout)
    sock = _ping_socket()
    if sock is None:
        return None
    with sock:
        try:
            sock.sendto(_PING_PACKET, (ip, 0))
        except OSError:
            return False
        return ip in _collect_pings(sock, {ip}, timeout, stop_when_all=True)


def _collect_pings(sock: socket.socket, wanted: set[str], timeout: float, stop_when_all=False) -> set[str]:
    """Echo replies from `wanted` addresses that arrive within `timeout` seconds."""
    got: set[str] = set()
    deadline = time.monotonic() + timeout
    while True:
        got |= _drain_pings(sock, wanted)
        left = deadline - time.monotonic()
        if left <= 0 or (stop_when_all and got >= wanted):
            return got
        try:
            select.select([sock], [], [], min(left, 0.2))
        except (OSError, ValueError):
            return got


def _drain_pings(sock: socket.socket, wanted: set[str]) -> set[str]:
    got = set()
    for _ in range(10000):
        try:
            data, addr = sock.recvfrom(1024)
        except (BlockingIOError, InterruptedError):
            break
        except OSError:
            continue  # a queued ICMP error for an earlier send; keep reading
        if data and data[0] == 0 and addr[0] in wanted:  # echo reply
            got.add(addr[0])
    return got


def arp_table(path: str = "/proc/net/arp") -> dict[str, str]:
    """IP -> MAC for complete entries in the OS neighbour table (Linux /proc, Windows `arp -a`)."""
    if winnet.IS_WINDOWS and path == "/proc/net/arp":
        return winnet.arp_table()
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


# ------------------------------------------------------------ phase 1
def arp_sweep(ips: list[str], progress: _Progress | None = None) -> tuple[dict[str, str], set[str], set[str]]:
    """Find every device on a directly connected network.

    Returns ({ip: mac} from ARP, {ips that answered ping}, {ips only known from
    an older cache entry, to be confirmed with verify_cached}).
    """
    wanted = set(ips)
    macs: dict[str, str] = {}
    pinged: set[str] = set()
    icmp = _ping_socket()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setblocking(False)

    def harvest():
        for ip, mac in arp_table().items():
            if ip in wanted:
                macs[ip] = mac

    # Entries already cached may be stale (a device that has since left the network).
    cached_before = {ip for ip in arp_table() if ip in wanted}
    try:
        for start in range(0, len(ips), ARP_CHUNK):
            chunk = ips[start:start + ARP_CHUNK]
            began = time.monotonic()
            for ip in chunk:
                try:
                    if icmp is not None:
                        icmp.sendto(_PING_PACKET, (ip, 0))
                    else:  # port 9 = discard: harmless, and still triggers ARP
                        udp.sendto(b"", (ip, 9))
                except OSError:
                    pass
            if icmp is not None:
                pinged |= _collect_pings(icmp, wanted, max(0.0, ARP_CHUNK_SECONDS - (time.monotonic() - began)))
            else:
                time.sleep(max(0.0, ARP_CHUNK_SECONDS - (time.monotonic() - began)))
            harvest()
            if progress:
                progress.add(len(chunk))
        # Late answers from the last chunk.
        if icmp is not None:
            pinged |= _collect_pings(icmp, wanted, 1.0)
        else:
            time.sleep(1.0)
        harvest()
    finally:
        udp.close()
        if icmp is not None:
            icmp.close()
    # Cached before the sweep and silent since: maybe a device that has left.
    unconfirmed = {ip for ip in macs if ip in cached_before and ip not in pinged}
    return macs, pinged, unconfirmed


# Neighbour states (linux/neighbour.h)
NUD_INCOMPLETE, NUD_FAILED = 0x01, 0x20
CACHED_CHECK_SECONDS = 60.0  # longest a stale entry can look valid: reachable (<=45 s) + delay 5 s + probes 3 s


def neighbour_states() -> dict[str, tuple[int, float]] | None:
    """{ip: (state, seconds since the device last proved it is there)} from the kernel (Linux netlink).

    None when netlink is unavailable. /proc/net/arp cannot tell a freshly
    confirmed entry from an old one; this can.
    """
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)  # NETLINK_ROUTE
    except (OSError, AttributeError):
        return None
    hz = 100.0  # the kernel reports these times in USER_HZ ticks
    out: dict[str, tuple[int, float]] = {}
    with sock:
        sock.settimeout(2.0)
        # nlmsghdr + ndmsg: RTM_GETNEIGH (30), NLM_F_REQUEST | NLM_F_DUMP
        sock.send(struct.pack("=IHHII", 28, 30, 0x301, 1, 0) + struct.pack("=BBHiHBB", socket.AF_INET, 0, 0, 0, 0, 0, 0))
        try:
            while True:
                data = sock.recv(65536)
                off = 0
                while off + 16 <= len(data):
                    length, mtype = struct.unpack_from("=IH", data, off)
                    if mtype == 3 or length < 16:  # NLMSG_DONE
                        return out
                    if mtype == 2:  # NLMSG_ERROR
                        return None
                    if mtype == 28:  # RTM_NEWNEIGH
                        state = struct.unpack_from("=H", data, off + 16 + 8)[0]
                        ip, confirmed = None, None
                        a = off + 16 + 12
                        while a + 4 <= off + length:
                            alen, atype = struct.unpack_from("=HH", data, a)
                            if alen < 4:
                                break
                            if atype == 1 and alen == 8:    # NDA_DST
                                ip = socket.inet_ntoa(data[a + 4:a + 8])
                            elif atype == 3 and alen >= 8:  # NDA_CACHEINFO: confirmed is first
                                confirmed = struct.unpack_from("=I", data, a + 4)[0] / hz
                            a += (alen + 3) & ~3
                        if ip:
                            out[ip] = (state, confirmed if confirmed is not None else float("inf"))
                    off += (length + 3) & ~3
        except (OSError, struct.error):
            return out or None


def verify_cached(ips: set[str], since: float, *, max_wait: float = CACHED_CHECK_SECONDS) -> set[str]:
    """Which of these cached-but-silent neighbours are really still on the network.

    `since` is the monotonic time the sweep started. A device that has left
    ends up "failed"/"incomplete" once the kernel re-checks it; one that is
    still there (even if it drops every ping and connection) answers that
    re-check, which updates its "last confirmed" time.
    """
    if not ips:
        return set()
    log.info("Confirming %d cached device(s) that answered nothing yet", len(ips))
    undecided, present = set(ips), set()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    deadline = since + max_wait
    try:
        while undecided:
            for ip in undecided:  # keep traffic flowing so the kernel re-checks the entry
                try:
                    udp.sendto(b"", (ip, 9))
                except OSError:
                    pass
            states = neighbour_states()
            if states is None:  # no netlink: fall back to "still complete after the wait"
                if time.monotonic() >= deadline:
                    table = arp_table()
                    present |= {ip for ip in undecided if ip in table}
                    break
            else:
                elapsed = time.monotonic() - since
                for ip in list(undecided):
                    state, confirmed_ago = states.get(ip, (NUD_FAILED, float("inf")))
                    if state & (NUD_INCOMPLETE | NUD_FAILED) or ip not in states:
                        undecided.discard(ip)
                    elif confirmed_ago < elapsed:  # answered ARP after the sweep started
                        undecided.discard(ip)
                        present.add(ip)
                if time.monotonic() >= deadline:
                    present |= undecided  # cannot tell: report rather than hide a device
                    break
            if undecided:
                time.sleep(1.0)
    finally:
        udp.close()
    for ip in sorted(set(ips) - present, key=ipaddress.ip_address):
        log.info("%s: no longer on the network (old cache entry); not reported", ip)
    return present


def ping_sweep(ips: list[str], timeout: float = 1.0, rate: int = 2000,
               progress: _Progress | None = None) -> set[str]:
    """Ping many addresses at once. Returns those that answered (empty if ping is not allowed)."""
    if winnet.ping_available():
        return winnet.ping_many(ips, timeout=timeout, progress=progress)
    sock = _ping_socket()
    if sock is None:
        return set()
    wanted, got = set(ips), set()
    batch = max(1, rate // 20)
    try:
        for start in range(0, len(ips), batch):
            began = time.monotonic()
            for ip in ips[start:start + batch]:
                try:
                    sock.sendto(_PING_PACKET, (ip, 0))
                except OSError:
                    pass
            got |= _collect_pings(sock, wanted, max(0.0, 0.05 - (time.monotonic() - began)))
            if progress:
                progress.add(len(ips[start:start + batch]))
        got |= _collect_pings(sock, wanted, timeout)
    finally:
        sock.close()
    return got


# ---------------------------------------------------------------- names
def reverse_dns(ips: list[str], timeout: float = 3.0) -> dict[str, str]:
    names: dict[str, str] = {}

    def lookup(ip):
        try:
            names[ip] = socket.gethostbyaddr(ip)[0]
        except (OSError, UnicodeError):
            pass

    for start in range(0, len(ips), 256):
        threads = [threading.Thread(target=lookup, args=(ip,), daemon=True) for ip in ips[start:start + 256]]
        for t in threads:
            t.start()
        deadline = time.monotonic() + timeout
        for t in threads:
            t.join(max(0.0, deadline - time.monotonic()))
    return dict(names)


def _nbstat_query(txid: int) -> bytes:
    # NetBIOS "node status" request for the wildcard name "*" (RFC 1002 4.2.17).
    encoded = b"CK" + b"A" * 30
    return struct.pack(">HHHHHH", txid, 0, 1, 0, 0, 0) + b"\x20" + encoded + b"\x00" + struct.pack(">HH", 0x21, 1)


def parse_nbstat(data: bytes) -> str | None:
    """The computer name from a NetBIOS node status response."""
    try:
        off = 12
        if data[off] & 0xC0 == 0xC0:
            off += 2
        else:
            while data[off]:
                off += data[off] + 1
            off += 1
        off += 10  # type, class, TTL, data length
        count = data[off]
        off += 1
        for i in range(count):
            entry = data[off + 18 * i: off + 18 * (i + 1)]
            if len(entry) < 18:
                break
            name = entry[:15].decode("latin-1").strip()
            suffix, flags = entry[15], struct.unpack(">H", entry[16:18])[0]
            if suffix == 0x00 and not flags & 0x8000 and name:  # unique workstation name
                return name
    except (IndexError, struct.error):
        return None
    return None


def _dns_name(data: bytes, off: int) -> tuple[str, int]:
    """Read a (possibly compressed) DNS name. Returns (name, offset after it)."""
    labels, end, jumps = [], None, 0
    while True:
        length = data[off]
        if length & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((length & 0x3F) << 8) | data[off + 1]
            jumps += 1
            if jumps > 20:
                raise IndexError("loop")
            continue
        off += 1
        if length == 0:
            break
        labels.append(data[off:off + length].decode("utf-8", "replace"))
        off += length
    return ".".join(labels), (end if end is not None else off)


def _ptr_query(txid: int, ip: str) -> bytes:
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    qname = b"".join(bytes([len(p)]) + p.encode() for p in rev.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", txid, 0, 1, 0, 0, 0) + qname + struct.pack(">HH", 12, 1)


def parse_ptr_answer(data: bytes) -> str | None:
    """The first PTR name in a DNS / mDNS response."""
    try:
        qd, an = struct.unpack(">HH", data[4:8])
        off = 12
        for _ in range(qd):
            _, off = _dns_name(data, off)
            off += 4
        for _ in range(an):
            _, off = _dns_name(data, off)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            off += 10
            if rtype == 12:
                name, _ = _dns_name(data, off)
                return name.rstrip(".") or None
            off += rdlen
    except (IndexError, struct.error):
        return None
    return None


def _udp_names(ips: list[str], port: int, build, parse, timeout: float = 1.5) -> dict[str, str]:
    """Send one small UDP query to each address and collect the names that come back."""
    if not ips:
        return {}
    names: dict[str, str] = {}
    wanted = set(ips)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return {}
    with sock:
        sock.setblocking(False)
        for i, ip in enumerate(ips):
            try:
                sock.sendto(build(i & 0xFFFF, ip), (ip, port))
            except OSError:
                pass
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and len(names) < len(wanted):
            try:
                ready, _, _ = select.select([sock], [], [], max(0.0, deadline - time.monotonic()))
            except (OSError, ValueError):
                break
            if not ready:
                break
            for _ in range(1000):
                try:
                    data, addr = sock.recvfrom(4096)
                except (BlockingIOError, InterruptedError):
                    break
                except OSError:
                    continue  # ICMP port unreachable from a device without the service
                if addr[0] in wanted and addr[0] not in names:
                    name = parse(data)
                    if name:
                        names[addr[0]] = name
    return names


def netbios_names(ips: list[str], timeout: float = 1.5) -> dict[str, str]:
    """Windows / Samba computer names (NetBIOS node status, UDP 137)."""
    v4 = [ip for ip in ips if ":" not in ip]
    return _udp_names(v4, 137, lambda txid, ip: _nbstat_query(txid), parse_nbstat, timeout)


def mdns_names(ips: list[str], timeout: float = 1.5) -> dict[str, str]:
    """Bonjour / Avahi names (unicast mDNS reverse lookup, UDP 5353)."""
    v4 = [ip for ip in ips if ":" not in ip]
    return _udp_names(v4, 5353, _ptr_query, parse_ptr_answer, timeout)


def lookup_names(hosts: list[Host]) -> None:
    ips = [h.ip for h in hosts]
    found: dict[str, dict[str, str]] = {}

    def run(key, fn):
        try:
            found[key] = fn(ips)
        except Exception as exc:  # noqa: BLE001 - names are a nice-to-have
            log.debug("%s lookup failed: %s", key, exc)
            found[key] = {}

    threads = [threading.Thread(target=run, args=(k, f), daemon=True)
               for k, f in (("dns", reverse_dns), ("netbios", netbios_names), ("mdns", mdns_names))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    for host in hosts:
        host.hostname = found.get("dns", {}).get(host.ip)
        host.netbios_name = found.get("netbios", {}).get(host.ip)
        host.mdns_name = found.get("mdns", {}).get(host.ip)


# ------------------------------------------------------------- discover
def _is_local(ip: str, networks) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr.version == n.version and addr in n for n in networks)


def find_devices(targets: list[str], *, timeout: float, parallel: int,
                 networks=None, own=None, on_found=None) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Phase 1. Returns ({ip: reasons found}, {ip: mac})."""
    networks = local_networks() if networks is None else networks
    own = local_addresses() if own is None else own
    local = [ip for ip in targets if _is_local(ip, networks)]
    routed = [ip for ip in targets if not _is_local(ip, networks)]
    progress = _Progress(len(targets) + len(routed))  # routed addresses: ping, then TCP
    alive: dict[str, list[str]] = {}

    def mark(ip, reason):
        reasons = alive.setdefault(ip, [])
        if reason not in reasons:
            reasons.append(reason)
        if on_found and len(reasons) == 1:
            on_found(ip)

    for ip in targets:
        if ip in own:
            mark(ip, "self")

    macs: dict[str, str] = {}
    if local:
        macs, pinged, cached = arp_sweep(local, progress)
        for ip in macs:
            mark(ip, "arp-cached" if ip in cached else "arp")
        for ip in pinged:
            mark(ip, "ping")
    if routed:
        for ip in ping_sweep(routed, timeout=min(timeout, 1.0), progress=progress):
            mark(ip, "ping")
        rest = [ip for ip in routed if ip not in alive]
        progress.add(len(routed) - len(rest))
        answered: set[str] = set()
        counted: set[str] = set()
        left = {ip: len(LIVENESS_PORTS) for ip in rest}

        def on_result(ip, port, state):
            if state != "silent":
                answered.add(ip)
            left[ip] -= 1
            if ip not in counted and (ip in answered or left[ip] == 0):
                counted.add(ip)
                progress.add(1)

        connect_scan({ip: list(LIVENESS_PORTS) for ip in rest}, timeout=min(timeout, 1.0),
                     parallel=parallel, per_host=len(LIVENESS_PORTS), on_result=on_result)
        for ip in answered:
            mark(ip, "tcp")
    progress.add(progress.total)
    return alive, macs


def scan_ports(ips: list[str], ports: list[int], *, timeout: float, parallel: int, per_host: int,
               skip_firewalled: bool, on_open=None) -> dict[str, Host]:
    """Phase 2a: which ports are open on each device."""
    hosts = {ip: Host(ip=ip) for ip in ips}
    if not ips or not ports:
        return hosts
    # Check the common ports first. A device that answers none of them (not even
    # with "closed") drops everything: skip its remaining ports unless asked not to.
    first = [p for p in ports if p in set(PROFILES["standard"])] or ports[:50]
    rest = [p for p in ports if p not in set(first)]
    progress = _Progress(len(ips) * len(ports))

    def on_result(ip, port, state):
        host = hosts[ip]
        host.ports_checked += 1
        if state == "open":
            host.answered = True
            host.open_ports[port] = service_name(port)
            log.info("%s: port %d open (%s)", ip, port, host.open_ports[port])
            if on_open:
                on_open(ip, port, host.open_ports[port])
        elif state == "closed":
            host.answered = True
        progress.add(1)

    connect_scan({ip: list(first) for ip in ips}, timeout=timeout, parallel=parallel, per_host=per_host,
                 on_result=on_result)
    if rest:
        todo = [ip for ip in ips if hosts[ip].answered or not skip_firewalled]
        skipped = len(ips) - len(todo)
        if skipped:
            log.info("%d device(s) answered none of the common ports (firewalled): skipping their other ports",
                     skipped)
            progress.add(skipped * len(rest))
        connect_scan({ip: list(rest) for ip in todo}, timeout=timeout, parallel=parallel,
                     per_host=per_host, on_result=on_result)
    return hosts


def identify_services(hosts: list[Host], timeout: float, workers: int = 32) -> None:
    """Phase 2b: what each open port runs (one connection per open port)."""
    jobs = [(h, p) for h in hosts for p in sorted(h.open_ports)]
    if not jobs:
        return
    log.info("Stage: Identifying services (%d open port(s))", len(jobs))
    progress = _Progress(len(jobs))

    def run(job):
        host, port = job
        state, info = _probe(host.ip, port, timeout)
        progress.add(1)
        return host, port, state, info

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(jobs)))) as pool:
        for host, port, state, info in pool.map(run, jobs):
            if state != "open":  # gone on the second look: a short-lived port, not a service
                log.info("%s: port %d no longer open; not reported", host.ip, port)
                del host.open_ports[port]
                continue
            if info.get("service"):
                host.open_ports[port] = info["service"]
            host.services[port] = {**info, "service": host.open_ports[port]}
            if info.get("banner"):
                host.banners[port] = info["banner"]


def discover(
    scope: Scope,
    *,
    ports: list[int] | None = None,
    timeout: float = 1.5,
    workers: int = 512,
    per_host: int = 64,
    probe_modbus_devices: bool = True,
    skip_silent: bool = True,
    profile: str = "standard",
    board=None,
) -> list[Host]:
    """Find every device in scope, its open ports, services and names. Returns all live devices.

    `board`: optional scanner.live.LiveBoard, told about each device and open port as they are found.
    """
    if profile not in PROFILES:
        raise ValueError(f"profile must be one of {sorted(PROFILES)}")
    targets = [str(ip) for ip in scope.hosts() if scope.contains(ip)]
    scan_list = ports if ports is not None else PROFILES[profile]
    gateway = default_gateway()
    own = local_addresses()

    # ---- Phase 1: who is there?
    sweep_started = time.monotonic()
    if skip_silent:
        log.info("Stage: Finding devices (%d addresses)", len(targets))
        alive, macs = find_devices(targets, timeout=timeout, parallel=workers, own=own,
                                   on_found=board.found if board else None)
    else:  # --probe-silent: treat every address as a possible device
        alive, macs = {ip: [] for ip in targets}, arp_table()
    log.info("Found %d live device(s) out of %d addresses", len(alive), len(targets))
    if board and skip_silent:
        for ip in alive:
            board.found(ip, macs.get(ip))
        board.checking(alive)

    # Devices only known from an older ARP cache entry: confirm they are still
    # there while the port scan runs (a device that has left must not be listed).
    cached = {ip for ip, reasons in alive.items() if reasons == ["arp-cached"]}
    confirmed: set[str] = set()
    checker = threading.Thread(target=lambda: confirmed.update(verify_cached(cached, sweep_started)),
                               name="arp-confirm", daemon=True)
    checker.start()

    # ---- Phase 2: what runs on each device?
    live = sorted(alive, key=ipaddress.ip_address)
    log.info("Stage: Checking ports on %d device(s) (%d ports each)", len(live), len(scan_list))
    by_ip = scan_ports(live, scan_list, timeout=timeout, parallel=workers, per_host=per_host,
                       skip_firewalled=skip_silent and profile != "thorough",
                       on_open=board.port if board else None)
    hosts = [by_ip[ip] for ip in live]
    identify_services(hosts, timeout)

    log.info("Stage: Looking up device names")
    neighbours = {**macs, **arp_table()}  # phase 2 traffic can add entries
    lookup_names(hosts)
    checker.join(CACHED_CHECK_SECONDS + 10)
    keep = []
    for host in hosts:
        host.found_by = ["arp" if r == "arp-cached" else r for r in alive.get(host.ip, [])]
        if host.ip in cached and not host.answered and host.ip not in confirmed:
            continue  # an old cache entry for a device that has left the network
        if host.answered and "tcp" not in host.found_by:
            host.found_by.append("tcp")
        host.mac = neighbours.get(host.ip)
        host.role = "self" if host.ip in own else "gateway" if host.ip == gateway else None
        if not skip_silent and not host.answered and not host.mac:
            continue  # --probe-silent: nothing there after all
        keep.append(host)
        if board:
            board.host(host, done=not (probe_modbus_devices and MODBUS_PORT in host.open_ports))
        label = host.hostname or host.netbios_name or host.mdns_name or ""
        ports_text = ", ".join(f"{p}/{n}" for p, n in sorted(host.open_ports.items())) or "no open ports"
        log.info("%s%s: %s", host.ip, f" ({label})" if label else "", ports_text)

    if probe_modbus_devices:
        for host in keep:
            if MODBUS_PORT in host.open_ports:
                scope.require(host.ip)
                host.modbus = probe_modbus(host.ip, timeout=timeout)
                if board:
                    board.host(host)
    if board:
        kept = {h.ip for h in keep}
        for ip in live:
            if ip not in kept:
                board.remove(ip)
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
