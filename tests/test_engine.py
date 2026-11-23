"""Detection engine rules (monitor/engine.py) fed with crafted Modbus traffic."""
from datetime import datetime, time

import pytest
from frames import (
    adu,
    diagnostics,
    exception,
    read_holding,
    read_holding_response,
    umas,
    write_single,
)

import site_config
from alerts import AlertSink
from baseline import Baseline
from engine import Detector

PLC, HMI, ATTACKER = "172.28.0.10", "172.28.0.20", "172.28.0.30"
MONDAY_NOON = datetime(2026, 11, 23, 12, 0)


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class Client:
    """One TCP connection to the PLC, tracking sequence numbers."""

    def __init__(self, detector, ip, port=40000):
        self.d, self.ip, self.port = detector, ip, port
        self.seq, self.rseq, self.tid = 1000, 5000, 0

    def send(self, pdu, now=0.0):
        self.tid += 1
        data = adu(self.tid, pdu)
        self.d.process_segment(self.ip, self.port, PLC, 502, self.seq, data, now=now)
        self.seq += len(data)
        return self.tid

    def reply(self, tid, pdu, now=0.0):
        data = adu(tid, pdu)
        self.d.process_segment(PLC, 502, self.ip, self.port, self.rseq, data, now=now)
        self.rseq += len(data)


@pytest.fixture
def make(tmp_path):
    def _make(baseline=None, wallclock=MONDAY_NOON, **overrides):
        cfg = site_config.lab_defaults()
        cfg.alert_log_path = str(tmp_path / "alerts.jsonl")
        for key, value in overrides.items():
            setattr(cfg, key, value)
        sink = AlertSink(cfg.alert_log_path, console=False)
        det = Detector(cfg, sink, baseline, wallclock=lambda: wallclock)
        return det, sink
    return _make


def types(sink):
    return [a["alert_type"] for a in sink.recent]


def test_unauthorized_out_of_range_write(make):
    det, sink = make()
    Client(det, ATTACKER).send(write_single(0, 50000))
    assert types(sink) == ["UNAUTHORIZED_WRITE", "OUT_OF_RANGE"]
    assert sink.recent[0]["attack"]["id"] == "T0855"
    assert sink.recent[1]["attack"]["id"] == "T0836"
    assert sink.recent[0]["asset"] == "plc"


def test_authorized_in_range_write_is_quiet(make):
    det, sink = make()
    Client(det, HMI).send(write_single(0, 13500))
    assert types(sink) == []


def test_authorized_out_of_range_write_still_flagged(make):
    det, sink = make()
    Client(det, HMI).send(write_single(2, 9000))
    assert types(sink) == ["OUT_OF_RANGE"]


def test_split_segment_write_detected(make):
    det, sink = make()
    data = adu(1, write_single(0, 50000))
    det.process_segment(ATTACKER, 40000, PLC, 502, 100, data[:4])
    det.process_segment(ATTACKER, 40000, PLC, 502, 104, data[4:])
    assert "UNAUTHORIZED_WRITE" in types(sink)


def test_retransmission_alerts_once(make):
    det, sink = make()
    data = adu(1, write_single(1, 7))
    det.process_segment(ATTACKER, 40000, PLC, 502, 100, data)
    det.process_segment(ATTACKER, 40000, PLC, 502, 100, data)
    assert types(sink).count("UNAUTHORIZED_WRITE") == 1


def test_flood(make):
    det, sink = make()
    client = Client(det, ATTACKER)
    for i in range(20):
        client.send(read_holding(0, 4), now=i * 0.05)
    assert types(sink).count("FLOOD") == 1
    assert sink.recent[-1]["attack"]["id"] == "T0814"


def test_normal_polling_is_not_a_flood(make):
    det, sink = make()
    client = Client(det, HMI)
    for i in range(50):
        client.send(read_holding(0, 4), now=i * 3.0)
    assert "FLOOD" not in types(sink)


@pytest.mark.parametrize("sub,kind,technique", [(1, "DEVICE_RESTART", "T0816"),
                                                (4, "FORCE_LISTEN_ONLY", "T0814")])
def test_diagnostics_dos_is_critical(make, sub, kind, technique):
    det, sink = make()
    Client(det, HMI).send(diagnostics(sub))  # even from an authorized host
    assert types(sink) == [kind]
    assert sink.recent[0]["severity"] == "CRITICAL"
    assert sink.recent[0]["attack"]["id"] == technique


def test_umas_stop_from_unauthorized_is_critical(make):
    det, sink = make()
    Client(det, ATTACKER).send(umas(0x41))
    alert = sink.recent[0]
    assert alert["alert_type"] == "ENGINEERING_COMMAND" and alert["severity"] == "CRITICAL"
    assert alert["attack"]["id"] == "T0858"


def test_umas_download_outside_maintenance_window(make):
    window = site_config.MaintenanceWindow(days=frozenset({5}), start=time(2), end=time(6))
    det, sink = make(maintenance_windows=[window])
    Client(det, HMI).send(umas(0x31))
    assert sink.recent[0]["severity"] == "HIGH"
    assert sink.recent[0]["attack"]["id"] == "T0843"


def test_umas_download_inside_maintenance_window_is_quiet(make):
    window = site_config.MaintenanceWindow(days=frozenset({0}), start=time(9), end=time(17))
    det, sink = make(maintenance_windows=[window])
    Client(det, HMI).send(umas(0x31))
    assert types(sink) == []


def test_read_response_range_uses_requested_address(make):
    det, sink = make()
    client = Client(det, HMI)
    tid = client.send(read_holding(2, 1))          # frequency register only
    client.reply(tid, read_holding_response([7000]))
    alert = sink.recent[0]
    assert alert["alert_type"] == "PROCESS_VALUE_OUT_OF_RANGE"
    assert alert["register"] == 2 and alert["value"] == 7000
    # Same value again within the cooldown: no duplicate.
    tid = client.send(read_holding(2, 1), now=1.0)
    client.reply(tid, read_holding_response([7000]), now=1.0)
    assert types(sink).count("PROCESS_VALUE_OUT_OF_RANGE") == 1


def test_in_range_read_response_is_quiet(make):
    det, sink = make()
    client = Client(det, HMI)
    tid = client.send(read_holding(0, 4))
    client.reply(tid, read_holding_response([13500, 95, 6000, 1]))
    assert types(sink) == []


def test_exception_burst_is_recon_scan(make):
    det, sink = make(flood_threshold=1000)
    client = Client(det, ATTACKER)
    for i in range(12):
        tid = client.send(bytes([0x41]), now=float(i))  # unsupported function code
        client.reply(tid, exception(0x41, 1), now=float(i))
    assert types(sink).count("RECON_SCAN") == 1
    recon = next(a for a in sink.recent if a["alert_type"] == "RECON_SCAN")
    assert recon["source_ip"] == ATTACKER and recon["attack"]["id"] == "T0846"


def test_device_id_read_from_unknown_host(make):
    det, sink = make()
    Client(det, ATTACKER).send(bytes([43, 0x0E, 1, 0]))
    assert types(sink) == ["RECON_DEVICE_ID"]


def test_baseline_learn_then_enforce(make, tmp_path):
    clock = Clock()
    base = Baseline(str(tmp_path / "baseline.json"), "learn", learn_seconds=60, clock=clock)
    det, sink = make(baseline=base)
    hmi = Client(det, HMI)
    hmi.send(read_holding(0, 4))
    clock.now = 61
    det.tick(now=61)
    assert base.mode == "enforce" and (tmp_path / "baseline.json").exists()

    hmi.send(read_holding(0, 4), now=62)          # known: quiet
    attacker = Client(det, ATTACKER, port=41000)
    attacker.send(read_holding(0, 4), now=63)
    attacker.send(read_holding(0, 4), now=64)     # alerted once only
    hmi.send(bytes([4]) + bytes(4), now=65)       # HMI uses a new function code

    novel = [a for a in sink.recent if a["alert_type"].startswith("NEW_")]
    assert [a["alert_type"] for a in novel] == ["NEW_DEVICE", "NEW_FUNCTION_CODE"]
    assert novel[0]["severity"] == "HIGH"


def test_enforce_without_baseline_file_falls_back_to_learning(tmp_path):
    base = Baseline(str(tmp_path / "missing.json"), "enforce", learn_seconds=10)
    assert base.mode == "learn"


def test_restart_with_existing_baseline_enforces_immediately(tmp_path):
    path = str(tmp_path / "baseline.json")
    first = Baseline(path, "learn", learn_seconds=0)
    first.observe(HMI, PLC, 3)
    assert first.maybe_finish_learning()
    # Sensor restarts with the same "learn" config: it must NOT re-learn.
    restarted = Baseline(path, "learn", learn_seconds=3600)
    assert restarted.mode == "enforce"
    assert restarted.observe(ATTACKER, PLC, 3)[0][0] == "NEW_DEVICE"


def test_alerts_written_as_jsonl(make, tmp_path):
    import json
    det, sink = make()
    Client(det, ATTACKER).send(write_single(0, 50000))
    lines = (tmp_path / "alerts.jsonl").read_text().splitlines()
    record = json.loads(lines[0])
    assert record["product"] == "ics-ids" and record["alert_type"] == "UNAUTHORIZED_WRITE"
