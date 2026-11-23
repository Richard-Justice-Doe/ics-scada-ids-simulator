"""TCP reassembly and Modbus request parsing (shared/modbus.py)."""
from frames import adu, write_multiple, write_single

from modbus import SEQ_MOD, FlowTable, StreamReassembler, fc_name, parse_adus, parse_request


def test_single_segment_single_adu():
    r = StreamReassembler()
    out = r.feed(100, adu(1, write_single(0, 50000)))
    assert len(out) == 1
    assert out[0].function_code == 6 and out[0].transaction_id == 1


def test_adu_split_across_segments():
    frame = adu(7, write_single(3, 0))
    r = StreamReassembler()
    assert r.feed(1000, frame[:5]) == []
    out = r.feed(1005, frame[5:])
    assert [a.transaction_id for a in out] == [7]


def test_two_adus_in_one_segment():
    data = adu(1, write_single(0, 1)) + adu(2, write_single(1, 2))
    out = StreamReassembler().feed(0, data)
    assert [a.transaction_id for a in out] == [1, 2]


def test_retransmission_is_not_double_counted():
    frame = adu(1, write_single(0, 1))
    r = StreamReassembler()
    assert len(r.feed(500, frame)) == 1
    assert r.feed(500, frame) == []


def test_partial_overlap_retransmission():
    frame1, frame2 = adu(1, write_single(0, 1)), adu(2, write_single(1, 2))
    r = StreamReassembler()
    r.feed(0, frame1 + frame2[:4])
    # Retransmit that re-sends the 4 bytes already seen plus the rest.
    out = r.feed(len(frame1), frame2)
    assert [a.transaction_id for a in out] == [2]


def test_gap_drops_partial_and_resyncs():
    frame = adu(1, write_single(0, 1))
    r = StreamReassembler()
    r.feed(0, frame[:6])                     # partial
    out = r.feed(1000, adu(9, write_single(0, 2)))  # bytes 6..999 lost
    assert [a.transaction_id for a in out] == [9]
    assert r.gaps == 1


def test_sequence_wraparound():
    frame = adu(4, write_single(0, 1))
    r = StreamReassembler()
    start = SEQ_MOD - 3
    assert r.feed(start, frame[:3]) == []
    out = r.feed(0, frame[3:])
    assert [a.transaction_id for a in out] == [4]


def test_non_modbus_bytes_are_dropped():
    r = StreamReassembler()
    assert r.feed(0, b"GET / HTTP/1.1\r\n\r\n") == []
    assert r.malformed == 1
    assert len(r.feed(18, adu(1, write_single(0, 1)))) == 1


def test_parse_adus_rejects_bad_length():
    bad = b"\x00\x01\x00\x00\x01\x00\x01\x06"  # length 256 > 254
    adus, consumed, malformed = parse_adus(bad)
    assert adus == [] and malformed


def test_parse_write_multiple():
    body = write_multiple(10, [1, 2, 3])[1:]
    req = parse_request(16, body)
    assert req.write_start == 10 and req.write_values == (1, 2, 3)


def test_fc_name_exception():
    assert fc_name(0x83) == "read_holding_registers (exception)"


def test_flow_table_is_bounded_and_prunes():
    table = FlowTable(max_flows=2, idle_seconds=10)
    for i in range(3):
        table.feed(("10.0.0.1", 1000 + i, "10.0.0.2", 502), 0, b"", now=float(i))
    assert len(table) == 2
    table.prune(now=100.0)
    assert len(table) == 0
