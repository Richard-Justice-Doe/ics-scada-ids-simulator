"""Suricata eve.json bridge (sensor/eve_bridge.py)."""
import json
import os
import sys

import pytest

from eve_bridge import convert, follow


def event(**alert):
    return {"event_type": "alert", "src_ip": "10.0.0.9", "dest_ip": "10.20.30.10",
            "src_port": 51000, "dest_port": 502, "proto": "TCP", "app_proto": "modbus",
            "alert": {"signature": "test", "signature_id": 2000000, "severity": 2, **alert}}


def test_metadata_drives_severity_and_technique():
    out = convert(event(metadata={"mitre_ics": ["T0816"], "ics_severity": ["critical"]}))
    assert out["severity"] == "CRITICAL" and out["technique"] == "T0816"
    assert out["alert_type"] == "SURICATA" and "sid 2000000" in out["details"]


def test_local_rule_fallback_without_metadata():
    out = convert(event(signature_id=1900003))
    assert out["severity"] == "CRITICAL" and out["technique"] == "T0843"


def test_suricata_priority_mapping():
    assert convert(event(severity=1))["severity"] == "HIGH"
    assert convert(event(severity=3))["severity"] == "LOW"


def test_non_alert_events_ignored():
    assert convert({"event_type": "flow"}) is None


@pytest.mark.skipif(sys.platform == "win32", reason="rotation renames the file while it is open, which Windows forbids; "
                    "the Suricata bridge runs on Linux sensors")
def test_follow_reads_lines_and_rotation(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text(json.dumps({"n": 1}) + "\n" + '{"n": 2', encoding="utf-8")
    sleeps = []

    def fake_sleep(_):
        sleeps.append(1)
        if len(sleeps) == 1:      # finish the partial line
            with open(path, "a", encoding="utf-8") as f:
                f.write("}\n")
        elif len(sleeps) == 2:    # rotate: new file, new inode
            os.replace(path, tmp_path / "eve.json.1")
            path.write_text(json.dumps({"n": 3}) + "\n", encoding="utf-8")

    lines = follow(str(path), start_at_end=False, sleep=fake_sleep)
    assert [json.loads(next(lines))["n"] for _ in range(3)] == [1, 2, 3]
