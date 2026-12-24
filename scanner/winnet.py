"""
Windows support for discovery: interfaces, default gateway, ARP table and ping.

The Linux code reads /proc and uses unprivileged ICMP sockets, which Windows
does not have. Without this module a scan run natively on Windows would still
work but would quietly miss every device that drops TCP connections, which on
OT networks is most of them. Nothing here needs administrator rights:

  * interfaces / gateway   PowerShell Get-NetIPAddress / Get-NetRoute (JSON), once per process
  * ARP table              `arp -a` (fast; called repeatedly during a sweep)
  * ping                   IcmpSendEcho from iphlpapi.dll, in a small thread pool
"""
from __future__ import annotations

import functools
import ipaddress
import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

IS_WINDOWS = sys.platform == "win32"
PING_THREADS = 64
_SKIP_ALIASES = ("Loopback", "vEthernet", "Bluetooth")  # Hyper-V/WSL/Docker virtual switches, loopback
_ARP_LINE = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+(\S+)")
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _powershell_json(command: str, timeout: float = 20.0):
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", f"{command} | ConvertTo-Json -Compress"],
            capture_output=True, text=True, timeout=timeout, creationflags=_NO_WINDOW, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    try:
        data = json.loads(out) if out.strip() else []
    except json.JSONDecodeError:
        return []
    return data if isinstance(data, list) else [data]


def parse_ip_addresses(rows: list[dict]) -> list[ipaddress.IPv4Interface]:
    found = []
    for row in rows:
        if not isinstance(row, dict) or str(row.get("InterfaceAlias", "")).startswith(_SKIP_ALIASES):
            continue
        try:
            iface = ipaddress.ip_interface(f'{row["IPAddress"]}/{int(row["PrefixLength"])}')
        except (KeyError, ValueError, TypeError):
            continue
        ip = iface.ip
        if ip.version != 4 or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            continue
        if iface not in found:
            found.append(iface)
    return found


@functools.lru_cache(maxsize=1)
def interfaces() -> tuple[ipaddress.IPv4Interface, ...]:
    """This machine's IPv4 addresses with their real prefix lengths."""
    return tuple(parse_ip_addresses(_powershell_json(
        "Get-NetIPAddress -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength,InterfaceAlias")))


def parse_default_route(rows: list[dict]) -> str | None:
    best = None
    for row in rows:
        if not isinstance(row, dict):
            continue
        hop = str(row.get("NextHop", ""))
        try:
            if ipaddress.ip_address(hop).is_unspecified:
                continue
        except ValueError:
            continue
        metric = int(row.get("RouteMetric") or 0) + int(row.get("InterfaceMetric") or 0)
        if best is None or metric < best[0]:
            best = (metric, hop)
    return best[1] if best else None


@functools.lru_cache(maxsize=1)
def default_gateway() -> str | None:
    return parse_default_route(_powershell_json(
        "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 | "
        "Select-Object NextHop,RouteMetric,InterfaceMetric"))


def parse_arp(text: str) -> dict[str, str]:
    """`arp -a` output -> {ip: "aa:bb:cc:dd:ee:ff"}, real devices only (no broadcast/multicast)."""
    table = {}
    for line in text.splitlines():
        m = _ARP_LINE.match(line)
        if not m:
            continue
        ip, mac = m.group(1), m.group(2).lower().replace("-", ":")
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_multicast or ip.endswith(".255") or mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            continue
        if int(mac[:2], 16) & 1:  # group (multicast) MAC
            continue
        table[ip] = mac
    return table


def arp_table() -> dict[str, str]:
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10,
                             creationflags=_NO_WINDOW, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_arp(out)


# ------------------------------------------------------------------ ping
def _icmp_api():
    import ctypes
    from ctypes import wintypes

    class IP_OPTION_INFORMATION(ctypes.Structure):
        _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                    ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]

    class ICMP_ECHO_REPLY(ctypes.Structure):
        _fields_ = [("Address", wintypes.ULONG), ("Status", wintypes.ULONG), ("RoundTripTime", wintypes.ULONG),
                    ("DataSize", ctypes.c_ushort), ("Reserved", ctypes.c_ushort), ("Data", ctypes.c_void_p),
                    ("Options", IP_OPTION_INFORMATION)]

    iphlpapi = ctypes.WinDLL("iphlpapi.dll")
    iphlpapi.IcmpCreateFile.restype = wintypes.HANDLE
    iphlpapi.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
    iphlpapi.IcmpSendEcho.argtypes = [wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p, wintypes.WORD,
                                      ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
    iphlpapi.IcmpSendEcho.restype = wintypes.DWORD
    return ctypes, iphlpapi, ICMP_ECHO_REPLY


@functools.lru_cache(maxsize=1)
def _api():
    try:
        return _icmp_api()
    except (OSError, AttributeError, ImportError):
        return None


def ping_one(ip: str, timeout: float) -> bool:
    api = _api()
    if api is None:
        return False
    ctypes, iphlpapi, reply_type = api
    import socket
    try:
        dest = int.from_bytes(socket.inet_aton(ip), "little")
    except OSError:
        return False
    handle = iphlpapi.IcmpCreateFile()
    if not handle or handle == ctypes.c_void_p(-1).value:
        return False
    try:
        payload = b"ics-scan"
        buf = ctypes.create_string_buffer(ctypes.sizeof(reply_type) + len(payload) + 8)
        n = iphlpapi.IcmpSendEcho(handle, dest, payload, len(payload), None, buf, len(buf),
                                  max(1, int(timeout * 1000)))
        if n == 0:
            return False
        reply = reply_type.from_buffer(buf)
        return reply.Status == 0 and reply.Address == dest  # IP_SUCCESS from the address we asked
    finally:
        iphlpapi.IcmpCloseHandle(handle)


def ping_available() -> bool:
    return IS_WINDOWS and _api() is not None


def ping_many(ips: list[str], timeout: float = 1.0, progress=None) -> set[str]:
    """Ping addresses in parallel (at most PING_THREADS in flight). Returns those that answered."""
    if not ping_available() or not ips:
        return set()
    alive = set()
    with ThreadPoolExecutor(max_workers=min(PING_THREADS, len(ips))) as pool:
        for ip, ok in zip(ips, pool.map(lambda a: ping_one(a, timeout), ips)):
            if ok:
                alive.add(ip)
            if progress:
                progress.add(1)
    return alive


# ------------------------------------------------------------ fast refusals
# Windows retries a connection attempt twice after the target refuses it (RST), so a closed
# port takes about 2 s to report "refused". With the scanner's 1 s timeout that made closed
# ports look silent (and devices with only closed ports look firewalled). SIO_TCP_INITIAL_RTO
# with "no SYN retransmissions" makes a refusal immediate. Within a 1-2 s timeout Windows would
# not have retransmitted a lost SYN anyway (initial RTO is 1 s or more), so nothing is lost.
_SIO_TCP_INITIAL_RTO = 0x98000011
_NO_SYN_RETRANSMISSIONS = 0xFE
_UNSPECIFIED_RTT = 0xFFFF
_rto_ok = IS_WINDOWS


def fast_refusal(sock) -> None:
    """Make `sock` (TCP, before connect) report a refused connection at once. No-op off Windows."""
    global _rto_ok
    if not _rto_ok:
        return
    try:
        import ctypes
        from ctypes import wintypes

        class _Params(ctypes.Structure):
            _fields_ = [("Rtt", ctypes.c_ushort), ("MaxSynRetransmissions", ctypes.c_ubyte)]

        params = _Params(_UNSPECIFIED_RTT, _NO_SYN_RETRANSMISSIONS)
        out = wintypes.DWORD()
        rc = ctypes.WinDLL("ws2_32").WSAIoctl(ctypes.c_size_t(sock.fileno()), _SIO_TCP_INITIAL_RTO,
                                              ctypes.byref(params), ctypes.sizeof(params), None, 0,
                                              ctypes.byref(out), None, None)
        if rc != 0:
            _rto_ok = False  # older Windows without the option: keep the default behaviour
    except (OSError, AttributeError, ValueError):
        _rto_ok = False
