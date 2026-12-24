"""Security report (facts from the data, checked AI summary) and single-device re-scan."""
import json
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from analyst import report
from app import create_app

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
PLC, CAM = "10.0.0.10", "10.0.0.99"


def facts(**over):
    args = dict(
        site="Plant <A>", days=7, now=NOW,
        devices=[{"ip": PLC, "name": "PLC-1", "type": "PLC", "worst": "CRITICAL", "unknown": False, "kev": True,
                  "finding_counts": {"CRITICAL": 1, "HIGH": 2}},
                 {"ip": CAM, "type": "Camera", "worst": None, "unknown": True, "finding_counts": {}}],
        scans=[{"meta": {"id": "a", "finished": "2026-12-23T02:31:00Z", "kind": "scan", "schedule_id": "s1"}},
               {"meta": {"id": "b", "finished": "2026-12-22T10:00:00Z", "kind": "scan", "rescan_of": "a"}},
               {"meta": {"id": "c", "finished": "2026-11-01T00:00:00Z", "kind": "scan"}}],   # outside the period
        changes=[{"created": "2026-12-23T02:40:00Z", "new_devices": [{"ip": CAM, "type": "Camera"}],
                  "new_problems": [{"severity": "HIGH", "host": PLC, "title": "Web admin without login"}],
                  "fixed_problems": [{"host": PLC, "title": "Telnet open"}]},
                 {"created": "2026-12-22T02:30:00Z", "skipped": True}],
        fixes=[{"state": "verified", "host": PLC, "port": 23, "title": "Telnet open", "checked_at": "2026-12-23T02:31:00Z"},
               {"state": "not_fixed", "host": PLC, "port": 80, "title": "Default password"},
               {"state": "accepted", "host": CAM, "port": None, "title": "Old firmware", "note": "replaced in March"}],
        alerts=[{"timestamp": "2026-12-23T09:00:00Z", "severity": "HIGH", "alert_type": "MODBUS_WRITE"},
                {"timestamp": "2026-12-01T09:00:00Z", "severity": "LOW", "alert_type": "PORT_SCAN"}],
        incidents=[{"end": "2026-12-23T09:05:00Z"}],
        review={"overview": "Flat network.", "generated": "2026-12-23T03:00:00Z", "by": "rules",
                "priorities": [{"title": "Block Modbus from the office LAN", "why": "Unauthenticated writes", "fix": "ACL"}]},
    )
    args.update(over)
    return report.build_facts(**args)


def test_facts_are_counted_from_the_data():
    f = facts()
    assert f["network"]["devices"] == 2 and f["network"]["unknown_devices"] == 1
    assert f["network"]["open_problems"] == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 0}
    assert f["activity"]["scans"] == 2 and f["activity"]["scheduled_scans"] == 1 and f["activity"]["device_rescans"] == 1
    assert f["activity"]["sensor_alerts"] == 1 and f["activity"]["incidents"] == 1
    assert f["changes"]["scheduled_runs"] == 1 and f["changes"]["skipped_runs"] == 1
    assert f["changes"]["notable"] == [f"New device {CAM} (Camera)", f"New HIGH problem on {PLC}: Web admin without login"]
    assert f["fix_tracking"]["verified_fixed"] == 1 and f["fix_tracking"]["verified_this_period"] == 1
    assert f["fix_tracking"]["still_present"] == [f"{PLC}:80 Default password"]
    assert f["top_priorities"][0]["title"] == "Block Modbus from the office LAN"


class FakeClient:
    model = "tiny"

    def __init__(self, reply):
        self.reply = reply

    def chat(self, messages, schema):
        assert "Every number you write must appear in the facts" in messages[0]["content"]
        return json.dumps(self.reply)


def test_grounded_ai_summary_is_used():
    f = facts()
    out = report.ai_summary(FakeClient({"summary": "2 devices; 1 has an actively exploited vulnerability.",
                                        "next_steps": ["Block Modbus from the office LAN"]}), f)
    assert out["by"] == "tiny" and out["next_steps"] == ["Block Modbus from the office LAN"]


def test_invented_numbers_are_withheld():
    f = facts()
    out = report.ai_summary(FakeClient({"summary": "There are 17 critical problems across 40 devices.",
                                        "next_steps": []}), f)
    assert out["by"] == "rules" and "17" in out["ai_withheld"] and "40" in out["ai_withheld"]
    assert "2 known devices" in out["summary"]


def test_model_failure_falls_back():
    class Broken:
        model = "x"

        def chat(self, *a):
            raise RuntimeError("connection refused")
    out = report.ai_summary(Broken(), facts())
    assert out["by"] == "rules" and "connection refused" in out["ai_error"]
    assert report.ai_summary(None, facts())["by"] == "rules"


def test_render_escapes_and_contains_sections():
    f = facts(devices=[{"ip": PLC, "name": "<script>alert(1)</script>", "worst": "HIGH",
                        "finding_counts": {"HIGH": 1}}])
    s = report.rule_summary(f)
    page = report.render_html(f, s)
    assert "<script>alert" not in page and "&lt;script&gt;" in page and "Plant &lt;A&gt;" in page
    md = report.render_markdown(f, s)
    for heading in ("## Summary", "## The network now", "## What changed", "## Fix tracking", "## Top priorities"):
        assert heading in md


def post(c, url, body=None):
    token = re.search(r'name="csrf-token" content="([^"]+)"', c.get("/").get_data(as_text=True)).group(1)
    return c.post(url, json=body or {}, headers={"X-CSRF-Token": token})


def test_report_endpoints(tmp_path):
    c = create_app(["/nonexistent"], allow_no_auth=True, memory_dir=str(tmp_path / "mem")).test_client()
    assert post(c, "/api/reports", {"days": 3}).status_code == 400
    assert post(c, "/api/reports", {"days": 7}).status_code == 202
    deadline = time.time() + 15
    data = c.get("/api/reports").get_json()
    while data["job"]["state"] == "running" and time.time() < deadline:
        time.sleep(0.1)
        data = c.get("/api/reports").get_json()
    assert data["job"]["state"] == "done", data["job"]
    rep = data["reports"][0]
    assert rep["by"] == "rules" and rep["days"] == 7
    page = c.get(f"/api/reports/{rep['id']}.html")
    assert page.status_code == 200 and b"Security report" in page.data
    assert c.get(f"/api/reports/{rep['id']}.md").headers["Content-Disposition"].startswith("attachment")
    assert c.get("/api/reports/../../etc.md").status_code == 404
    assert c.get(f"/api/reports/{rep['id']}.json").status_code == 404


# ------------------------------------------------------------------ re-scan
def make_scan(root: Path, sid: str, started: str, devices, kind="scan", status="done"):
    d = root / sid
    d.mkdir(parents=True)
    (d / "meta.json").write_text(json.dumps({"id": sid, "status": status, "kind": kind, "started": started,
                                             "ticket": "CHG-7", "profile": "thorough", "gentle": True,
                                             "modbus_probe": False}))
    (d / "devices.json").write_text(json.dumps([{"ip": ip} for ip in devices]))


def test_rescan_one_device(tmp_path, monkeypatch):
    import scan_runner
    from scan_runner import ScanError, ScanManager

    seen = {}
    real_popen = scan_runner.subprocess.Popen

    def fake_popen(cmd, **kw):
        seen["cmd"] = cmd
        return real_popen([sys.executable, "-c", "pass"], **kw)

    monkeypatch.setattr(scan_runner.subprocess, "Popen", fake_popen)
    root = tmp_path / "scans"
    m = ScanManager(str(root), "127.0.0.0/8", scanner_home=str(ROOT), detect=lambda: [])
    recent = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    old = (datetime.now(timezone.utc) - timedelta(days=40)).strftime("%Y-%m-%dT%H:%M:%SZ")
    make_scan(root, "20261223T020000Z-aaaaaa", recent, ["127.0.0.5"])
    make_scan(root, "20261101T020000Z-bbbbbb", old, ["127.0.0.5"])
    make_scan(root, "20261222T020000Z-cccccc", recent, ["127.0.0.5"], kind="capture")

    with pytest.raises(ScanError, match="not in this scan"):
        m.rescan("20261223T020000Z-aaaaaa", "127.0.0.9", operator="bob")
    with pytest.raises(ScanError, match="older than"):
        m.rescan("20261101T020000Z-bbbbbb", "127.0.0.5", operator="bob")
    with pytest.raises(ScanError, match="active scan"):
        m.rescan("20261222T020000Z-cccccc", "127.0.0.5", operator="bob")
    with pytest.raises(ScanError):
        m.rescan("../etc", "127.0.0.5", operator="bob")

    meta = m.rescan("20261223T020000Z-aaaaaa", "127.0.0.5", operator="bob")
    cmd = seen["cmd"]
    assert cmd[cmd.index("--scope") + 1] == "127.0.0.5/32"
    assert cmd[cmd.index("--ticket") + 1] == "CHG-7" and cmd[cmd.index("--profile") + 1] == "thorough"
    assert "--no-modbus-probe" in cmd and cmd[cmd.index("--target") + 1] == "all"
    assert meta["rescan_of"] == "20261223T020000Z-aaaaaa" and meta["operator"] == "bob"
