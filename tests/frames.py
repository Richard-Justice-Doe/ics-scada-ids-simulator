"""Helpers that build raw Modbus/TCP bytes for tests."""
from __future__ import annotations


def u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def adu(tid: int, pdu: bytes, unit: int = 1) -> bytes:
    """MBAP header + PDU."""
    return u16(tid) + u16(0) + u16(len(pdu) + 1) + bytes([unit]) + pdu


def read_holding(start: int, count: int) -> bytes:
    return bytes([3]) + u16(start) + u16(count)


def read_holding_response(values: list[int]) -> bytes:
    data = b"".join(u16(v) for v in values)
    return bytes([3, len(data)]) + data


def write_single(addr: int, value: int) -> bytes:
    return bytes([6]) + u16(addr) + u16(value)


def write_multiple(addr: int, values: list[int]) -> bytes:
    data = b"".join(u16(v) for v in values)
    return bytes([16]) + u16(addr) + u16(len(values)) + bytes([len(data)]) + data


def diagnostics(sub: int) -> bytes:
    return bytes([8]) + u16(sub) + u16(0)


def umas(code: int, session: int = 0) -> bytes:
    return bytes([90, session, code])


def exception(fc: int, code: int = 1) -> bytes:
    return bytes([fc | 0x80, code])
