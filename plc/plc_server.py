"""
PLC simulator — Modbus/TCP server for the isolated ICS lab.

Simulates a 13.8 kV distribution-bus: voltage, current, frequency, and
breaker state. Holding registers are updated every 3–5 seconds with a
bounded random walk inside the defined normal operating range.
"""
from __future__ import annotations

import asyncio
import logging
import os
import random
import sys
from datetime import datetime, timezone

from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusServerContext,
    ModbusSlaveContext,
)
from pymodbus.device import ModbusDeviceIdentification
from pymodbus.server import StartAsyncTcpServer

from ics_config import PLC_LOG_PATH, PLC_PORT, REGISTER_COUNT, REGISTERS

FC_HOLDING = 3  # pymodbus datastore function-code key for holding registers

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(message)s"


def setup_logging() -> None:
    os.makedirs(os.path.dirname(PLC_LOG_PATH), exist_ok=True)
    handlers: list[logging.Handler] = [
        logging.FileHandler(PLC_LOG_PATH, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ]
    logging.basicConfig(level=logging.INFO, format=LOG_FORMAT, handlers=handlers)


def build_context() -> ModbusServerContext:
    initial = [REGISTERS[i]["nominal"] for i in range(REGISTER_COUNT)]
    block = ModbusSequentialDataBlock(0, initial + [0] * 96)
    store = ModbusSlaveContext(
        di=ModbusSequentialDataBlock(0, [0] * 100),
        co=ModbusSequentialDataBlock(0, [0] * 100),
        hr=block,
        ir=ModbusSequentialDataBlock(0, [0] * 100),
        zero_mode=True,
    )
    return ModbusServerContext(slaves=store, single=True)


def walk(value: int, spec: dict, max_step: int) -> int:
    nxt = value + random.randint(-max_step, max_step)
    return max(spec["min"], min(spec["max"], nxt))


def format_registers(values: list[int]) -> str:
    parts = []
    for addr, spec in REGISTERS.items():
        parts.append(f"{spec['name']}={values[addr]}{spec['unit']}")
    return " ".join(parts)


async def sensor_loop(context: ModbusServerContext) -> None:
    """Normal-operation scan: keep process values inside the allowed band."""
    voltage = REGISTERS[0]["nominal"]
    current = REGISTERS[1]["nominal"]
    frequency = REGISTERS[2]["nominal"]
    breaker = REGISTERS[3]["nominal"]

    while True:
        voltage = walk(voltage, REGISTERS[0], 40)
        current = walk(current, REGISTERS[1], 8)
        frequency = walk(frequency, REGISTERS[2], 8)
        values = [voltage, current, frequency, breaker]
        context[0].setValues(FC_HOLDING, 0, values)
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        logging.info("register update ts=%s %s", ts, format_registers(values))
        await asyncio.sleep(random.uniform(3.0, 5.0))


def identity() -> ModbusDeviceIdentification:
    info = ModbusDeviceIdentification()
    info.VendorName = "ICS-Lab"
    info.ProductCode = "SUB-138"
    info.VendorUrl = "http://localhost/lab-only"
    info.ProductName = "Substation Bus Simulator"
    info.ModelName = "PLC-SIM-01"
    info.MajorMinorRevision = "1.0"
    return info


async def main() -> None:
    setup_logging()
    context = build_context()
    logging.info(
        "PLC simulator starting on 0.0.0.0:%s (lab only — not real equipment)",
        PLC_PORT,
    )
    logging.info(
        "Normal ranges: voltage %s-%s V, current %s-%s A, freq %s-%s cHz, breaker=1",
        REGISTERS[0]["min"],
        REGISTERS[0]["max"],
        REGISTERS[1]["min"],
        REGISTERS[1]["max"],
        REGISTERS[2]["min"],
        REGISTERS[2]["max"],
    )
    asyncio.create_task(sensor_loop(context))
    await StartAsyncTcpServer(
        context=context,
        identity=identity(),
        address=("0.0.0.0", PLC_PORT),
    )


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logging.info("PLC simulator stopped")
