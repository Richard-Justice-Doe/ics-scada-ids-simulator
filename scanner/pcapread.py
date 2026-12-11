"""
Read pcap and pcapng traffic captures without third-party packages.

Capture files come from customers and are untrusted: every length is checked
before it is used, oversized blocks are rejected, and a truncated file simply
ends the packet stream. Only what the passive analysis needs is decoded:
Ethernet (with VLAN tags), Linux cooked capture, raw IP and BSD loopback
framing; ARP; IPv4 and IPv6; TCP and UDP ports, flags and payload.
"""
from __future__ import annotations

import ipaddress
import struct
from typing import BinaryIO, Iterator

MAX_PACKET = 262_144            # bytes kept per packet (snaplen of common tools)
MAX_BLOCK = 16 * 1024 * 1024    # larger records mean a corrupt or hostile file

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),   # microsecond
    b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9),   # nanosecond
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

ETH, NULL, RAW, RAW_ALT1, RAW_ALT2, SLL, SLL2, IPV4_LT, IPV6_LT = 1, 0, 101, 12, 14, 113, 276, 228, 229
ETH_IPV4, ETH_IPV6, ETH_ARP = 0x0800, 0x86DD, 0x0806
VLAN_TYPES = (0x8100, 0x88A8, 0x9100)
TCP, UDP = 6, 17


class CaptureError(ValueError):
    """The file is not a capture this reader understands (message is shown to the user)."""


def is_capture(head: bytes) -> bool:
    return head[:4] in PCAP_MAGICS or head[:4] == PCAPNG_MAGIC


class Packet:
    """One decoded packet. `proto` is "tcp", "udp", "arp" or "ip" (other / fragment)."""

    __slots__ = ("ts", "src_mac", "dst_mac", "src", "dst", "proto", "sport", "dport", "flags", "seq", "payload")

    def __init__(self, ts, src_mac, dst_mac, src, dst, proto, sport=0, dport=0, flags=0, seq=None, payload=b""):
        self.ts, self.src_mac, self.dst_mac = ts, src_mac, dst_mac
        self.src, self.dst, self.proto = src, dst, proto
        self.sport, self.dport, self.flags, self.seq, self.payload = sport, dport, flags, seq, payload


# ------------------------------------------------------------------ framing
def frames(handle: BinaryIO) -> Iterator[tuple[float, int, bytes]]:
    """(timestamp, link type, frame bytes) for every packet in a pcap or pcapng file."""
    head = handle.read(4)
    if head == PCAPNG_MAGIC:
        handle.seek(0)
        yield from _pcapng(handle)
        return
    if head not in PCAP_MAGICS:
        raise CaptureError("This is not a pcap or pcapng capture file.")
    endian, div = PCAP_MAGICS[head]
    rest = handle.read(20)
    if len(rest) < 20:
        raise CaptureError("The capture file is empty or cut off.")
    linktype = struct.unpack(endian + "I", rest[16:20])[0] & 0x0FFFFFFF
    record = struct.Struct(endian + "IIII")
    while True:
        hdr = handle.read(16)
        if len(hdr) < 16:
            return
        sec, frac, incl, _orig = record.unpack(hdr)
        if incl > MAX_BLOCK:
            raise CaptureError("The capture file is corrupt (impossible packet length).")
        data = handle.read(incl)
        if len(data) < incl:
            return  # capture cut off mid-packet: keep what we have
        yield sec + frac / div, linktype, data[:MAX_PACKET]


def _tsresol(value: int) -> float:
    exp = value & 0x7F
    if value & 0x80:
        return float(2 ** min(exp, 64))
    return float(10 ** min(exp, 18))


def _pcapng(handle: BinaryIO) -> Iterator[tuple[float, int, bytes]]:
    endian = "<"
    ifaces: list[tuple[int, float]] = []
    while True:
        hdr = handle.read(8)
        if len(hdr) < 8:
            return
        if hdr[:4] == PCAPNG_MAGIC:  # section header: sets the byte order
            bom = handle.read(4)
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise CaptureError("The capture file is corrupt (bad pcapng section header).")
            length = struct.unpack(endian + "I", hdr[4:8])[0]
            if length < 28 or length > MAX_BLOCK or length % 4:
                raise CaptureError("The capture file is corrupt (bad pcapng section length).")
            handle.read(length - 12)
            ifaces = []
            continue
        btype, length = struct.unpack(endian + "II", hdr)
        if length < 12 or length > MAX_BLOCK or length % 4:
            raise CaptureError("The capture file is corrupt (bad pcapng block length).")
        body = handle.read(length - 8)
        if len(body) < length - 8:
            return
        body = body[:-4]  # trailing copy of the block length
        if btype == 1 and len(body) >= 8:  # interface description
            linktype = struct.unpack(endian + "H", body[:2])[0]
            div, opts, i = 1e6, body[8:], 0
            while i + 4 <= len(opts):
                code, olen = struct.unpack(endian + "HH", opts[i:i + 4])
                if code == 0:
                    break
                if code == 9 and olen >= 1 and i + 4 < len(opts):
                    div = _tsresol(opts[i + 4])
                i += 4 + ((olen + 3) & ~3)
            ifaces.append((linktype, div))
        elif btype == 6 and len(body) >= 20:  # enhanced packet
            iid, hi, lo, cap, _orig = struct.unpack(endian + "IIIII", body[:20])
            if iid < len(ifaces):
                linktype, div = ifaces[iid]
                yield ((hi << 32) | lo) / div, linktype, body[20:20 + min(cap, MAX_PACKET)]
        elif btype == 3 and len(body) >= 4 and ifaces:  # simple packet (no timestamp)
            orig = struct.unpack(endian + "I", body[:4])[0]
            yield 0.0, ifaces[0][0], body[4:4 + min(orig, MAX_PACKET)]
        elif btype == 2 and len(body) >= 20:  # obsolete packet block
            iid, _drops, hi, lo, cap, _orig = struct.unpack(endian + "HHIIII", body[:20])
            if iid < len(ifaces):
                linktype, div = ifaces[iid]
                yield ((hi << 32) | lo) / div, linktype, body[20:20 + min(cap, MAX_PACKET)]


# ------------------------------------------------------------------ decoding
def _mac(raw: bytes) -> str:
    return raw.hex(":")


def _v4(raw: bytes) -> str:
    return "%d.%d.%d.%d" % (raw[0], raw[1], raw[2], raw[3])


def decode(ts: float, linktype: int, data: bytes) -> Packet | None:
    src_mac = dst_mac = None
    if linktype == ETH:
        if len(data) < 14:
            return None
        dst_mac, src_mac = _mac(data[0:6]), _mac(data[6:12])
        etype, off = int.from_bytes(data[12:14], "big"), 14
        while etype in VLAN_TYPES and len(data) >= off + 4:
            etype, off = int.from_bytes(data[off + 2:off + 4], "big"), off + 4
    elif linktype == SLL:
        if len(data) < 16:
            return None
        if int.from_bytes(data[4:6], "big") == 6:
            src_mac = _mac(data[6:12])
        etype, off = int.from_bytes(data[14:16], "big"), 16
    elif linktype == SLL2:
        if len(data) < 20:
            return None
        if data[11] == 6:
            src_mac = _mac(data[12:18])
        etype, off = int.from_bytes(data[0:2], "big"), 20
    elif linktype in (RAW, RAW_ALT1, RAW_ALT2, IPV4_LT, IPV6_LT):
        if not data:
            return None
        etype, off = (ETH_IPV4 if data[0] >> 4 == 4 else ETH_IPV6), 0
    elif linktype == NULL:
        if len(data) < 4:
            return None
        family = int.from_bytes(data[:4], "little") if data[0] else int.from_bytes(data[:4], "big")
        etype, off = (ETH_IPV4 if family == 2 else ETH_IPV6), 4
    else:
        return None
    body = data[off:]
    if etype == ETH_IPV4:
        return _ipv4(ts, src_mac, dst_mac, body)
    if etype == ETH_IPV6:
        return _ipv6(ts, src_mac, dst_mac, body)
    if etype == ETH_ARP:
        return _arp(ts, src_mac, dst_mac, body)
    return None


def _arp(ts, src_mac, dst_mac, b: bytes) -> Packet | None:
    # Ethernet/IPv4 ARP only: sender MAC/IP and target IP.
    if len(b) < 28 or b[0:2] != b"\x00\x01" or b[2:4] != b"\x08\x00" or b[4] != 6 or b[5] != 4:
        return None
    return Packet(ts, _mac(b[8:14]), dst_mac, _v4(b[14:18]), _v4(b[24:28]), "arp")


def _ipv4(ts, src_mac, dst_mac, b: bytes) -> Packet | None:
    if len(b) < 20 or b[0] >> 4 != 4:
        return None
    ihl = (b[0] & 0x0F) * 4
    total = int.from_bytes(b[2:4], "big")
    if ihl < 20 or len(b) < ihl:
        return None
    end = total if ihl <= total <= len(b) else len(b)  # TSO captures report total=0
    src, dst = _v4(b[12:16]), _v4(b[16:20])
    if int.from_bytes(b[6:8], "big") & 0x1FFF:  # later fragment: no transport header
        return Packet(ts, src_mac, dst_mac, src, dst, "ip")
    return _transport(ts, src_mac, dst_mac, src, dst, b[9], b[ihl:end])


def _ipv6(ts, src_mac, dst_mac, b: bytes) -> Packet | None:
    if len(b) < 40 or b[0] >> 4 != 6:
        return None
    src = str(ipaddress.IPv6Address(b[8:24]))
    dst = str(ipaddress.IPv6Address(b[24:40]))
    nxt, off = b[6], 40
    plen = int.from_bytes(b[4:6], "big")
    end = min(len(b), 40 + plen) if plen else len(b)  # 0 = jumbogram / offloaded
    for _ in range(8):  # extension headers
        if nxt in (0, 43, 60) and len(b) >= off + 2:
            nxt, off = b[off], off + (b[off + 1] + 1) * 8
        elif nxt == 44 and len(b) >= off + 8:
            if int.from_bytes(b[off + 2:off + 4], "big") >> 3:
                return Packet(ts, src_mac, dst_mac, src, dst, "ip")
            nxt, off = b[off], off + 8
        else:
            break
    return _transport(ts, src_mac, dst_mac, src, dst, nxt, b[off:max(off, end)])


def _transport(ts, src_mac, dst_mac, src, dst, proto: int, seg: bytes) -> Packet:
    if proto == TCP and len(seg) >= 20:
        doff = (seg[12] >> 4) * 4
        return Packet(ts, src_mac, dst_mac, src, dst, "tcp",
                      int.from_bytes(seg[0:2], "big"), int.from_bytes(seg[2:4], "big"),
                      seg[13], int.from_bytes(seg[4:8], "big"), seg[doff:] if 20 <= doff <= len(seg) else b"")
    if proto == UDP and len(seg) >= 8:
        return Packet(ts, src_mac, dst_mac, src, dst, "udp",
                      int.from_bytes(seg[0:2], "big"), int.from_bytes(seg[2:4], "big"), payload=seg[8:])
    return Packet(ts, src_mac, dst_mac, src, dst, "ip")


def packets(handle: BinaryIO) -> Iterator[Packet]:
    for ts, linktype, data in frames(handle):
        pkt = decode(ts, linktype, data)
        if pkt is not None:
            yield pkt
