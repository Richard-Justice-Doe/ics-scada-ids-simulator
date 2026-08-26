"""
ICS/SCADA network detector — SPAN/TAP on the simulated PLC segment.

Sniffs Modbus/TCP on the PLC interface (monitor shares the PLC network
namespace) and raises structured alerts for:

  * write commands from IPs that are not the authorized HMI
  * holding-register values outside the defined normal operating range
  * abnormally high request frequency (flood / DoS pattern)

This process is detection-only. It does not send packets on the wire.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

from scapy.all import IP, TCP, Raw, sniff  # type: ignore

from ics_config import (
    ALERT_LOG_PATH,
    AUTHORIZED_CLIENT_IPS,
    FLOOD_REQUEST_THRESHOLD,
    FLOOD_WINDOW_SECONDS,
    PLC_IP,
    PLC_PORT,
    REGISTERS,
)

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(message)s"
FLOOD_COOLDOWN_SECONDS = 5.0
FC_READ_HOLDING = 3
FC_WRITE_SINGLE = 6
FC_WRITE_MULTIPLE = 16

_request_times: dict[str, deque[float]] = defaultdict(deque)
_last_flood_alert: dict[str, float] = {}


def setup_logging() -> None:
    os.makedirs(os.path.dirname(ALERT_LOG_PATH), exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format=LOG_FORMAT,
        handlers=[
            logging.StreamHandler(sys.stdout),
        ],
    )


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def emit_alert(
    alert_type: str,
    severity: str,
    source_ip: str,
    dest_ip: str,
    details: str,
    extra: dict | None = None,
) -> None:
    record = {
        "timestamp": utc_now(),
        "alert_type": alert_type,
        "severity": severity,
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "asset": "plc",
        "details": details,
    }
    if extra:
        record.update(extra)
    line = json.dumps(record)
    with open(ALERT_LOG_PATH, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    target = f"{dest_ip} (PLC)" if dest_ip == PLC_IP else dest_ip
    print(
        "\n"
        "============================================================\n"
        f"[ICS-IDS ALERT] {record['timestamp']}\n"
        f"  Type     : {alert_type}\n"
        f"  Severity : {severity}\n"
        f"  Source   : {source_ip}\n"
        f"  Target   : {target}\n"
        f"  Details  : {details}\n"
        "============================================================\n",
        flush=True,
    )


def iter_mbap(payload: bytes):
    """Yield (function_code, pdu_body) for each complete Modbus/TCP ADU."""
    offset = 0
    while offset + 8 <= len(payload):
        protocol = int.from_bytes(payload[offset + 2 : offset + 4], "big")
        length = int.from_bytes(payload[offset + 4 : offset + 6], "big")
        if protocol != 0 or length < 2:
            break
        end = offset + 6 + length
        if end > len(payload):
            break
        function_code = payload[offset + 7]
        body = payload[offset + 8 : end]
        yield function_code, body
        offset = end


def decode_registers(raw: bytes) -> list[int]:
    values = []
    for i in range(0, len(raw) - 1, 2):
        values.append(int.from_bytes(raw[i : i + 2], "big"))
    return values


def range_violations(start_addr: int, values: list[int]) -> list[str]:
    notes = []
    for i, value in enumerate(values):
        addr = start_addr + i
        spec = REGISTERS.get(addr)
        if spec is None:
            continue
        if value < spec["min"] or value > spec["max"]:
            notes.append(
                f"HR{addr} {spec['name']}={value}{spec['unit']} "
                f"(allowed {spec['min']}-{spec['max']})"
            )
    return notes


def check_flood(src: str, dst: str, now: float) -> None:
    window = _request_times[src]
    window.append(now)
    cutoff = now - FLOOD_WINDOW_SECONDS
    while window and window[0] < cutoff:
        window.popleft()
    if len(window) < FLOOD_REQUEST_THRESHOLD:
        return
    last = _last_flood_alert.get(src, 0.0)
    if now - last < FLOOD_COOLDOWN_SECONDS:
        return
    _last_flood_alert[src] = now
    emit_alert(
        alert_type="FLOOD",
        severity="HIGH",
        source_ip=src,
        dest_ip=dst,
        details=(
            f"{len(window)} Modbus requests in {FLOOD_WINDOW_SECONDS:.1f}s "
            f"(threshold {FLOOD_REQUEST_THRESHOLD})"
        ),
        extra={"request_count": len(window)},
    )


def handle_request(src: str, dst: str, function_code: int, body: bytes) -> None:
    check_flood(src, dst, time.monotonic())

    if function_code == FC_WRITE_SINGLE and len(body) >= 4:
        addr = int.from_bytes(body[0:2], "big")
        value = int.from_bytes(body[2:4], "big")
        unauthorized = src not in AUTHORIZED_CLIENT_IPS
        if unauthorized:
            spec = REGISTERS.get(addr, {"name": f"hr{addr}"})
            emit_alert(
                alert_type="UNAUTHORIZED_WRITE",
                severity="HIGH",
                source_ip=src,
                dest_ip=dst,
                details=(
                    f"Modbus FC06 write from unexpected source {src} "
                    f"(authorized HMI={sorted(AUTHORIZED_CLIENT_IPS)}) "
                    f"to HR{addr} ({spec['name']}) value={value}"
                ),
                extra={"function_code": 6, "register": addr, "value": value},
            )
        for note in range_violations(addr, [value]):
            emit_alert(
                alert_type="OUT_OF_RANGE",
                severity="HIGH",
                source_ip=src,
                dest_ip=dst,
                details=f"Write injected out-of-range value: {note}",
                extra={"function_code": 6, "register": addr, "value": value},
            )

    elif function_code == FC_WRITE_MULTIPLE and len(body) >= 5:
        addr = int.from_bytes(body[0:2], "big")
        values = decode_registers(body[5:])
        if src not in AUTHORIZED_CLIENT_IPS:
            emit_alert(
                alert_type="UNAUTHORIZED_WRITE",
                severity="HIGH",
                source_ip=src,
                dest_ip=dst,
                details=(
                    f"Modbus FC16 write from unexpected source {src} "
                    f"starting HR{addr} values={values}"
                ),
                extra={"function_code": 16, "register": addr, "values": values},
            )
        for note in range_violations(addr, values):
            emit_alert(
                alert_type="OUT_OF_RANGE",
                severity="HIGH",
                source_ip=src,
                dest_ip=dst,
                details=f"Write injected out-of-range value: {note}",
                extra={"function_code": 16, "register": addr, "values": values},
            )


def handle_response(src: str, dst: str, function_code: int, body: bytes) -> None:
    # Read-holding response: byte count + register values. The starting
    # address is not in the response; this lab always polls from HR0.
    if function_code != FC_READ_HOLDING or len(body) < 3:
        return
    values = decode_registers(body[1:])
    for note in range_violations(0, values):
        emit_alert(
            alert_type="OUT_OF_RANGE",
            severity="MEDIUM",
            source_ip=src,
            dest_ip=dst,
            details=f"PLC read response contains {note}",
            extra={"function_code": 3, "values": values},
        )


def on_packet(pkt) -> None:
    if not pkt.haslayer(IP) or not pkt.haslayer(TCP) or not pkt.haslayer(Raw):
        return
    ip_layer = pkt[IP]
    tcp_layer = pkt[TCP]
    payload = bytes(pkt[Raw].load)
    if not payload:
        return

    for function_code, body in iter_mbap(payload):
        if tcp_layer.dport == PLC_PORT:
            handle_request(ip_layer.src, ip_layer.dst, function_code, body)
        elif tcp_layer.sport == PLC_PORT:
            handle_response(ip_layer.src, ip_layer.dst, function_code, body)


def main() -> None:
    setup_logging()
    logging.info("ICS detector starting (SPAN/TAP on PLC interface)")
    logging.info("Watching Modbus/TCP %s:%s", PLC_IP, PLC_PORT)
    logging.info("Authorized client IPs: %s", sorted(AUTHORIZED_CLIENT_IPS))
    logging.info("Alert log: %s", ALERT_LOG_PATH)
    sniff(
        iface="eth0",
        filter=f"tcp port {PLC_PORT}",
        prn=on_packet,
        store=False,
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        logging.info("Detector stopped")
    except PermissionError:
        logging.error("Need NET_RAW/NET_ADMIN to sniff; check compose cap_add")
        sys.exit(1)
