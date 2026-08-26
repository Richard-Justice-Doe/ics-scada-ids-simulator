"""
HMI client — authorized Modbus/TCP poller for the isolated ICS lab.

Reads the PLC holding registers on a slow operator-style interval and
prints a console/operator view. This container is the only client the
detector treats as authorized.
"""
from __future__ import annotations

import logging
import os
import sys
import time

from pymodbus.client import ModbusTcpClient
from pymodbus.exceptions import ModbusException

from ics_config import HMI_LOG_PATH, PLC_IP, PLC_PORT, REGISTERS, REGISTER_COUNT, MODBUS_SLAVE_ID

POLL_SECONDS = 3.0
LOG_FORMAT = "%(asctime)s [%(levelname)s] %(message)s"


def setup_logging() -> None:
    os.makedirs(os.path.dirname(HMI_LOG_PATH), exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format=LOG_FORMAT,
        handlers=[
            logging.FileHandler(HMI_LOG_PATH, encoding="utf-8"),
            logging.StreamHandler(sys.stdout),
        ],
    )


def format_reading(registers: list[int]) -> str:
    parts = []
    for addr, spec in REGISTERS.items():
        if addr < len(registers):
            if spec["name"] == "frequency_centihz":
                parts.append(f"{spec['description']}={registers[addr] / 100:.2f} Hz")
            elif spec["name"] == "breaker_closed":
                state = "CLOSED" if registers[addr] == 1 else "OPEN"
                parts.append(f"breaker={state}")
            else:
                parts.append(f"{spec['description']}={registers[addr]} {spec['unit']}")
    return " | ".join(parts)


def poll_once(client: ModbusTcpClient) -> None:
    result = client.read_holding_registers(
        address=0, count=REGISTER_COUNT, slave=MODBUS_SLAVE_ID
    )
    if result.isError():
        logging.warning("Modbus read error: %s", result)
        return
    logging.info("HMI reading  %s", format_reading(result.registers))


def main() -> None:
    setup_logging()
    logging.info("HMI starting — polling PLC %s:%s every %.0fs", PLC_IP, PLC_PORT, POLL_SECONDS)
    client = ModbusTcpClient(PLC_IP, port=PLC_PORT, timeout=3)

    while True:
        try:
            if not client.connected:
                if client.connect():
                    logging.info("Connected to PLC %s:%s", PLC_IP, PLC_PORT)
                else:
                    logging.warning("Waiting for PLC at %s:%s", PLC_IP, PLC_PORT)
                    time.sleep(2)
                    continue
            poll_once(client)
        except (OSError, ModbusException) as exc:
            logging.warning("Poll failed (%s); reconnecting", exc)
            try:
                client.close()
            except Exception:
                pass
            time.sleep(2)
            continue
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        logging.info("HMI stopped")
