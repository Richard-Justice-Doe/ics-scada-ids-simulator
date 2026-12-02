"""
Detect the networks this machine is directly connected to, so the console can
suggest "scan the network I'm on" without any hard-coded IP addresses.

Linux implementation (reads each interface's address and netmask via ioctl),
which is what the console container runs on. On other systems, or if that
fails, it falls back to the machine's primary address as a /24 guess.
Nothing is sent on the network.
"""
from __future__ import annotations

import ipaddress
import socket

SIOCGIFADDR = 0x8915
SIOCGIFNETMASK = 0x891B

# Container / virtual bridges on the host itself: not "the network I'm on".
_SKIP_PREFIXES = ("lo", "docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "podman")

# Address space a company network normally uses. Scans of other (public)
# addresses are refused unless an administrator allows them explicitly.
PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),   # carrier-grade NAT / some site networks
    ipaddress.ip_network("fc00::/7"),        # IPv6 unique local
]


def _usable(ip: ipaddress.IPv4Address) -> bool:
    return not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast)


def _linux_interfaces() -> list[ipaddress.IPv4Interface]:
    import fcntl  # Unix only
    import struct

    found: list[ipaddress.IPv4Interface] = []
    for _, name in socket.if_nameindex():
        if name.startswith(_SKIP_PREFIXES):
            continue
        request = struct.pack("256s", name.encode()[:15])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            try:
                addr = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), SIOCGIFADDR, request)[20:24])
                mask = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), SIOCGIFNETMASK, request)[20:24])
            except OSError:
                continue  # interface has no IPv4 address
        if not _usable(ipaddress.ip_address(addr)):
            continue
        iface = ipaddress.ip_interface(f"{addr}/{mask}")
        if iface not in found:
            found.append(iface)
    return found


def _primary_guess() -> list[ipaddress.IPv4Interface]:
    # A UDP "connect" only picks a route; no packet is sent.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 9))  # TEST-NET-1, never routed anywhere real
            addr = ipaddress.ip_address(sock.getsockname()[0])
    except OSError:
        return []
    if not _usable(addr):
        return []
    return [ipaddress.ip_interface(f"{addr}/24")]


def local_interfaces() -> list[ipaddress.IPv4Interface]:
    """This machine's IPv4 addresses with their networks (best effort, may be empty)."""
    from scanner import winnet
    if winnet.IS_WINDOWS:
        return list(winnet.interfaces()) or _primary_guess()
    try:
        found = _linux_interfaces()
    except (ImportError, OSError, AttributeError):
        found = []
    return found or _primary_guess()


def local_networks() -> list[ipaddress.IPv4Network]:
    """IPv4 networks of this machine's real interfaces (best effort, may be empty)."""
    nets: list[ipaddress.IPv4Network] = []
    for iface in local_interfaces():
        if iface.network not in nets:
            nets.append(iface.network)
    return nets


def local_addresses() -> set[str]:
    """This machine's own IPv4 addresses."""
    return {str(iface.ip) for iface in local_interfaces()}


def default_gateway(path: str = "/proc/net/route") -> str | None:
    """The default router's address (Linux or Windows), or None."""
    from scanner import winnet
    if winnet.IS_WINDOWS and path == "/proc/net/route":
        return winnet.default_gateway()
    try:
        with open(path, encoding="ascii", errors="replace") as handle:
            lines = handle.read().splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "00000000":
            try:
                return socket.inet_ntoa(bytes.fromhex(parts[2])[::-1])
            except (ValueError, OSError):
                return None
    return None
