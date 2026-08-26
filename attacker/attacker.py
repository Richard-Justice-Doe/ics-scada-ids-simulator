"""
ICS/SCADA lab traffic generator — FOR ISOLATED LAB/RESEARCH USE ONLY.

Do not point this script at real infrastructure, production PLCs, or any
network you do not own. It exists solely to exercise the detector in this
Docker Compose lab (target 172.28.0.10 on the ics-lab bridge).

This is not an exploit. It issues ordinary Modbus/TCP function codes against
the simulated PLC so students can watch the IDS raise alerts.

Modes
-----
  inject  Write a holding-register value outside the normal operating range
          (false sensor / unauthorized command).
  flood   Rapid repeated Modbus reads to mimic a request-flood / DoS pattern.
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
import time

from pymodbus.client import ModbusTcpClient

from ics_config import (
    ATTACKER_LOG_PATH,
    MODBUS_SLAVE_ID,
    PLC_IP,
    PLC_PORT,
    REGISTER_COUNT,
    REGISTERS,
)

# Hard allow-list: refuse to talk to anything except the lab PLC.
LAB_ONLY_TARGET = PLC_IP

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(message)s"

BANNER = """
================================================================
  ICS LAB TRAFFIC GENERATOR
  FOR ISOLATED LAB / RESEARCH USE ONLY
  Do not point at real infrastructure.
  Allowed target: {target}:{port}
================================================================
"""


def setup_logging() -> None:
    os.makedirs(os.path.dirname(ATTACKER_LOG_PATH), exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format=LOG_FORMAT,
        handlers=[
            logging.FileHandler(ATTACKER_LOG_PATH, encoding="utf-8"),
            logging.StreamHandler(sys.stdout),
        ],
    )


def enforce_lab_only(host: str) -> None:
    if host != LAB_ONLY_TARGET:
        logging.error(
            "Refusing to run: target %s is not the isolated lab PLC (%s).",
            host,
            LAB_ONLY_TARGET,
        )
        sys.exit(2)


def connect(host: str, port: int) -> ModbusTcpClient:
    client = ModbusTcpClient(host, port=port, timeout=3)
    if not client.connect():
        logging.error("Could not connect to lab PLC %s:%s", host, port)
        sys.exit(1)
    return client


def mode_inject(client: ModbusTcpClient, address: int, value: int) -> None:
    spec = REGISTERS[address]
    logging.info(
        "INJECT: unauthorized write HR%s (%s) value=%s (normal %s-%s %s)",
        address,
        spec["name"],
        value,
        spec["min"],
        spec["max"],
        spec["unit"],
    )
    result = client.write_register(address=address, value=value, slave=MODBUS_SLAVE_ID)
    if result.isError():
        logging.error("Write failed: %s", result)
        sys.exit(1)
    readback = client.read_holding_registers(
        address=address, count=1, slave=MODBUS_SLAVE_ID
    )
    if not readback.isError():
        logging.info("Write accepted by simulated PLC; readback=%s", readback.registers)


def mode_flood(client: ModbusTcpClient, duration: float, rate_delay: float) -> None:
    logging.info(
        "FLOOD: rapid Modbus reads for %.1fs (delay=%.4fs between requests)",
        duration,
        rate_delay,
    )
    end = time.time() + duration
    sent = 0
    errors = 0
    while time.time() < end:
        result = client.read_holding_registers(
            address=0, count=REGISTER_COUNT, slave=MODBUS_SLAVE_ID
        )
        sent += 1
        if result.isError():
            errors += 1
        if rate_delay:
            time.sleep(rate_delay)
    logging.info("Flood finished: requests=%s errors=%s", sent, errors)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Lab-only Modbus traffic generator for the ICS IDS simulator.",
        epilog="FOR ISOLATED LAB/RESEARCH USE ONLY — do not point at real infrastructure.",
    )
    parser.add_argument(
        "--mode",
        choices=("inject", "flood"),
        required=True,
        help="inject = unauthorized out-of-range write; flood = rapid reads",
    )
    parser.add_argument(
        "--target",
        default=LAB_ONLY_TARGET,
        help="Must be the lab PLC IP (default: 172.28.0.10). Other hosts are refused.",
    )
    parser.add_argument("--port", type=int, default=PLC_PORT)
    parser.add_argument(
        "--register",
        type=int,
        default=0,
        choices=sorted(REGISTERS),
        help="Holding-register address to overwrite in inject mode (default: 0 voltage)",
    )
    parser.add_argument(
        "--value",
        type=int,
        default=50000,
        help="Injected register value (default: 50000 V, far above 13.8 kV bus)",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=8.0,
        help="Flood duration in seconds (default: 8)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Sleep between flood requests in seconds (default: 0 = as fast as possible)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    setup_logging()
    print(BANNER.format(target=LAB_ONLY_TARGET, port=PLC_PORT), flush=True)
    enforce_lab_only(args.target)
    logging.info("Mode=%s target=%s:%s (lab only)", args.mode, args.target, args.port)

    client = connect(args.target, args.port)
    try:
        if args.mode == "inject":
            mode_inject(client, args.register, args.value)
        else:
            mode_flood(client, args.duration, args.delay)
    finally:
        client.close()
        logging.info("Disconnected from lab PLC")


if __name__ == "__main__":
    main()
