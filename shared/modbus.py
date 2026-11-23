"""
Modbus/TCP wire parsing with TCP stream reassembly.

The original detector parsed each captured packet on its own, so a Modbus
frame split across two TCP segments was missed and a retransmission was
counted twice. This module keeps a small per-flow buffer ordered by TCP
sequence number and yields only complete, well-formed ADUs.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass

MBAP_LEN = 7
MAX_LENGTH_FIELD = 254          # unit id (1) + max PDU (253)
MAX_BUFFER = 4 * (MBAP_LEN + 253)
SEQ_MOD = 1 << 32

FUNCTION_NAMES = {
    1: "read_coils",
    2: "read_discrete_inputs",
    3: "read_holding_registers",
    4: "read_input_registers",
    5: "write_single_coil",
    6: "write_single_register",
    7: "read_exception_status",
    8: "diagnostics",
    11: "get_comm_event_counter",
    12: "get_comm_event_log",
    15: "write_multiple_coils",
    16: "write_multiple_registers",
    17: "report_server_id",
    20: "read_file_record",
    21: "write_file_record",
    22: "mask_write_register",
    23: "read_write_multiple_registers",
    24: "read_fifo_queue",
    43: "encapsulated_interface (read device id)",
    90: "vendor: Schneider UMAS",
}

READ_FCS = frozenset({1, 2, 3, 4})
WRITE_FCS = frozenset({5, 6, 15, 16, 21, 22, 23})
REGISTER_WRITE_FCS = frozenset({6, 16, 23})  # writes whose resulting values we know
HOLDING_READ_FCS = frozenset({3, 23})
RECON_FCS = frozenset({17, 43})
DIAGNOSTICS_FC = 8
UMAS_FC = 90

DIAG_RESTART_COMMS = 0x0001
DIAG_FORCE_LISTEN_ONLY = 0x0004

# Schneider UMAS (FC 90) sub-functions with operational impact, per
# published UMAS protocol research. Unlisted codes are treated as generic.
UMAS_DANGEROUS = {
    0x30: ("initialize download", "T0843"),
    0x31: ("download block", "T0843"),
    0x32: ("end download", "T0843"),
    0x33: ("initialize upload", "T0845"),
    0x34: ("upload block", "T0845"),
    0x35: ("end upload", "T0845"),
    0x40: ("start PLC", "T0858"),
    0x41: ("stop PLC", "T0858"),
}


def fc_name(fc: int) -> str:
    base = fc & 0x7F
    name = FUNCTION_NAMES.get(base, f"fc{base}")
    return f"{name} (exception)" if fc & 0x80 else name


def decode_registers(raw: bytes) -> list[int]:
    return [int.from_bytes(raw[i:i + 2], "big") for i in range(0, len(raw) - 1, 2)]


def _bits(raw: bytes, count: int) -> list[int]:
    return [(raw[i // 8] >> (i % 8)) & 1 for i in range(min(count, len(raw) * 8))]


@dataclass(frozen=True)
class ADU:
    transaction_id: int
    unit_id: int
    function_code: int
    body: bytes

    @property
    def is_exception(self) -> bool:
        return bool(self.function_code & 0x80)


@dataclass(frozen=True)
class Request:
    read_start: int | None = None
    read_count: int | None = None
    write_start: int | None = None
    write_values: tuple[int, ...] = ()
    subfunction: int | None = None


def parse_request(fc: int, body: bytes) -> Request:
    """Decode the request fields the detection rules care about."""
    u16 = lambda off: int.from_bytes(body[off:off + 2], "big")  # noqa: E731
    if fc in READ_FCS and len(body) >= 4:
        return Request(read_start=u16(0), read_count=u16(2))
    if fc == 5 and len(body) >= 4:
        return Request(write_start=u16(0), write_values=(1 if u16(2) == 0xFF00 else 0,))
    if fc == 6 and len(body) >= 4:
        return Request(write_start=u16(0), write_values=(u16(2),))
    if fc == 15 and len(body) >= 5:
        return Request(write_start=u16(0), write_values=tuple(_bits(body[5:5 + body[4]], u16(2))))
    if fc == 16 and len(body) >= 5:
        return Request(write_start=u16(0), write_values=tuple(decode_registers(body[5:5 + body[4]])))
    if fc == 22 and len(body) >= 6:
        return Request(write_start=u16(0))
    if fc == 23 and len(body) >= 9:
        return Request(
            read_start=u16(0), read_count=u16(2), write_start=u16(4),
            write_values=tuple(decode_registers(body[9:9 + body[8]])),
        )
    if fc == DIAGNOSTICS_FC and len(body) >= 2:
        return Request(subfunction=u16(0))
    if fc == UMAS_FC and len(body) >= 2:
        return Request(subfunction=body[1])  # body[0] is the UMAS session id
    return Request()


def parse_adus(buffer: bytes | bytearray) -> tuple[list[ADU], int, bool]:
    """Parse complete ADUs from the front of buffer.

    Returns (adus, bytes_consumed, malformed). malformed=True means the bytes
    at the current offset are not a valid MBAP header.
    """
    adus: list[ADU] = []
    offset = 0
    while len(buffer) - offset >= MBAP_LEN + 1:
        protocol = int.from_bytes(buffer[offset + 2:offset + 4], "big")
        length = int.from_bytes(buffer[offset + 4:offset + 6], "big")
        if protocol != 0 or length < 2 or length > MAX_LENGTH_FIELD:
            return adus, offset, True
        end = offset + 6 + length
        if end > len(buffer):
            break
        adus.append(ADU(
            transaction_id=int.from_bytes(buffer[offset:offset + 2], "big"),
            unit_id=buffer[offset + 6],
            function_code=buffer[offset + 7],
            body=bytes(buffer[offset + 8:end]),
        ))
        offset = end
    return adus, offset, False


class StreamReassembler:
    """One direction of one TCP connection."""

    def __init__(self) -> None:
        self.buffer = bytearray()
        self.next_seq: int | None = None
        self.malformed = 0
        self.gaps = 0

    def feed(self, seq: int | None, data: bytes) -> list[ADU]:
        if not data:
            return []
        if seq is not None:
            end = (seq + len(data)) % SEQ_MOD
            if self.next_seq is None:
                self.next_seq = seq
            ahead = (seq - self.next_seq) % SEQ_MOD
            if ahead == 0:
                pass
            elif ahead < SEQ_MOD // 2:
                # Bytes are missing (capture loss): the buffered partial ADU can never complete.
                self.buffer.clear()
                self.gaps += 1
            else:
                overlap = (self.next_seq - seq) % SEQ_MOD
                if overlap >= len(data):
                    return []  # pure retransmission
                data = data[overlap:]
            self.next_seq = end

        self.buffer.extend(data)
        adus, consumed, malformed = parse_adus(self.buffer)
        if malformed:
            # Not Modbus framing (or desynchronised): drop and resync on the next segment.
            self.malformed += 1
            self.buffer.clear()
        else:
            del self.buffer[:consumed]
        if len(self.buffer) > MAX_BUFFER:
            self.malformed += 1
            self.buffer.clear()
        return adus


FlowKey = tuple[str, int, str, int]


class FlowTable:
    """Bounded set of reassemblers keyed by (src, sport, dst, dport)."""

    def __init__(self, max_flows: int = 10_000, idle_seconds: float = 600.0):
        self.max_flows = max_flows
        self.idle_seconds = idle_seconds
        self._flows: OrderedDict[FlowKey, list] = OrderedDict()

    def feed(self, key: FlowKey, seq: int | None, data: bytes, now: float) -> list[ADU]:
        entry = self._flows.get(key)
        if entry is None:
            entry = [StreamReassembler(), now]
            self._flows[key] = entry
            if len(self._flows) > self.max_flows:
                self._flows.popitem(last=False)
        else:
            entry[1] = now
            self._flows.move_to_end(key)
        return entry[0].feed(seq, data)

    def prune(self, now: float) -> None:
        while self._flows:
            key, (_, last_seen) = next(iter(self._flows.items()))
            if now - last_seen < self.idle_seconds:
                break
            self._flows.popitem(last=False)

    def __len__(self) -> int:
        return len(self._flows)
