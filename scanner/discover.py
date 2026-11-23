"""
Asset discovery for the ICS assessment scanner.

Safe-by-default, read-only reconnaissance of an authorized scope:

  * TCP connect scan (full handshake, no raw/SYN tricks) for common ICS and
    management ports - gentle on fragile OT stacks.
  * Passive banner capture on FTP/SSH/Telnet: we only read what the service
    volunteers on connect; nothing is sent.
  * For reachable Modbus/TCP hosts, a read-only probe: Read Device
    Identification (FC 0x2B/0x0E) and a single Read Holding Registers.
    No writes are ever sent to a discovered device.

Every target is checked against the Scope before any socket is opened.
"""
from __future__ import annotations

import logging
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from time import sleep

from shared.scope import Scope

log = logging.getLogger("scanner.discover")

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
}

# Management services that matter on OT assets (cleartext / remote control).
MGMT_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    443: "HTTPS",
    3389: "RDP",
    5900: "VNC",
    8080: "HTTP-alt",
}

DEFAULT_PORTS = {**ICS_PORTS, **MGMT_PORTS}
BANNER_PORTS = frozenset({21, 22, 23})
MODBUS_PORT = 502

# Modbus Read Device Identification object ids -> names.
DEVICE_ID_OBJECTS = {
    0: "VendorName",
    1: "ProductCode",
    2: "MajorMinorRevision",
    3: "VendorUrl",
    4: "ProductName",
    5: "ModelName",
    6: "UserApplicationName",
}


@dataclass
class Host:
    ip: str
    open_ports: dict[int, str] = field(default_factory=dict)
    banners: dict[int, str] = field(default_factory=dict)
    modbus: dict = field(default_factory=dict)


def _clean_banner(raw: bytes) -> str:
    text = raw.decode("latin-1", errors="replace")
    printable = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(printable.split())[:160]


def _probe(ip: str, port: int, timeout: float) -> tuple[bool, str]:
    """Full TCP connect; for banner ports, read (never send) a greeting."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            if port not in BANNER_PORTS:
                return True, ""
            sock.settimeout(min(timeout, 2.0))
            try:
                return True, _clean_banner(sock.recv(256))
            except OSError:
                return True, ""
    except OSError:
        return False, ""


def scan_host(ip: str, ports: list[int], timeout: float) -> Host:
    host = Host(ip=ip)
    for port in ports:
        is_open, banner = _probe(ip, port, timeout)
        if is_open:
            host.open_ports[port] = DEFAULT_PORTS.get(port, "unknown")
            if banner:
                host.banners[port] = banner
    return host


def discover(
    scope: Scope,
    *,
    ports: list[int] | None = None,
    timeout: float = 1.5,
    workers: int = 16,
    host_delay: float = 0.0,
    probe_modbus_devices: bool = True,
) -> list[Host]:
    """Sweep the authorized scope; return hosts with at least one open port."""
    targets = [str(ip) for ip in scope.hosts() if scope.contains(ip)]
    scan_ports = ports if ports is not None else list(DEFAULT_PORTS)
    log.info("Discovery over %d hosts, %d ports/host (timeout=%.1fs, workers=%d)",
             len(targets), len(scan_ports), timeout, workers)

    results: list[Host] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = []
        for ip in targets:
            futures.append(pool.submit(scan_host, ip, scan_ports, timeout))
            if host_delay:
                sleep(host_delay)
        for future in futures:
            host = future.result()
            if host.open_ports:
                results.append(host)
                log.info("%s: %s", host.ip,
                         ", ".join(f"{p}/{n}" for p, n in sorted(host.open_ports.items())))

    if probe_modbus_devices:
        for host in results:
            if MODBUS_PORT in host.open_ports:
                scope.require(host.ip)
                host.modbus = probe_modbus(host.ip, timeout=timeout)
    return results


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
