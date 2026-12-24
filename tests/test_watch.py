"""Scheduled scans with change alerts, and fix tracking verified by later scans."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from analyst.memory import site_knowledge
from app import create_app
from scan_runner import ScanError
from scheduler import GRACE, Scheduler, ScheduleError, change_text, compare, next_run
from shared.fix_status import fix_status, summary
from shared.scope import Scope
from shared.site_memory import MemoryError_, SiteMemory

TZ = timezone(timedelta(hours=1))
PLC, PC, NEW = "10.0.0.10", "10.0.0.20", "10.0.0.99"


def finding(host, port, title, sev="HIGH"):
    return {"host": host, "port": port, "title": title, "severity": sev}


def scan(sid, finished, devices, findings, kind="scan", **meta):
    return {"meta": {"id": sid, "finished": finished, "kind": kind, "status": "done", **meta},
            "devices": [{"ip": ip} for ip in devices], "findings": findings}


# ---------------------------------------------------------------- fix tracking
def test_mark_finding_validation_and_reopen(tmp_path):
    mem = SiteMemory(str(tmp_path))
    with pytest.raises(MemoryError_):
        mem.mark_finding(host="nope", port=502, title="x", status="fixed", note="", author="a")
    with pytest.raises(MemoryError_, match="why"):
        mem.mark_finding(host=PLC, port=502, title="Modbus open", status="accepted", note="", author="a")
    with pytest.raises(MemoryError_):
        mem.mark_finding(host=PLC, port=502, title="Modbus open", status="gone", note="", author="a")
    mem.mark_finding(host=PLC, port="502", title="Modbus open", status="fixed", note="firewall rule", author="a")
    assert list(mem.fix_marks()) == [f"{PLC}|502|Modbus open"]
    mem.mark_finding(host=PLC, port=502, title="Modbus open", status="open", note="", author="a")
    assert mem.fix_marks() == {}


def test_fix_status_states(tmp_path):
    mem = SiteMemory(str(tmp_path))
    for host, port, title, status in [(PLC, 502, "Modbus open", "fixed"), (PC, 445, "SMB open", "fixed"),
                                      (PC, 3389, "RDP open", "fixed"), (PC, None, "Old OS", "accepted"),
                                      (NEW, 22, "SSH weak", "fixed")]:
        mem.mark_finding(host=host, port=port, title=title, status=status, note="note", author="a")
    marks = mem.fix_marks()
    later = "2999-01-01T00:00:00Z"
    scans = [
        scan("s3", later, [PLC, PC], [finding(PC, 445, "SMB open")]),
        scan("s2", later, [NEW], [], kind="capture"),        # captures never verify
        scan("s1", "2000-01-01T00:00:00Z", [PLC, PC], []),   # older than the marks
    ]
    states = {e["title"]: e["state"] for e in fix_status(marks, scans)}
    assert states == {"Modbus open": "verified", "SMB open": "not_fixed", "RDP open": "verified",
                      "Old OS": "accepted", "SSH weak": "pending"}
    assert summary(fix_status(marks, scans)) == {"pending": 1, "verified": 2, "not_fixed": 1, "accepted": 1}


def test_fix_not_verified_by_a_search_that_skipped_the_port(tmp_path):
    mem = SiteMemory(str(tmp_path))
    mem.mark_finding(host=PC, port=3389, title="RDP open", status="fixed", note="", author="a")
    printers = scan("s1", "2999-01-01T00:00:00Z", [PC], [], profile="standard", target="printers")
    assert fix_status(mem.fix_marks(), [printers])[0]["state"] == "pending"
    everything = scan("s2", "2999-01-01T00:00:00Z", [PC], [], profile="standard", target="all")
    assert fix_status(mem.fix_marks(), [everything])[0]["state"] == "verified"


def test_ai_learns_from_fix_outcomes(tmp_path):
    mem = SiteMemory(str(tmp_path))
    mem.mark_finding(host=PLC, port=502, title="Modbus open", status="fixed", note="ACL on switch", author="a")
    mem.mark_finding(host=PC, port=445, title="SMB open", status="fixed", note="", author="a")
    mem.mark_finding(host=PC, port=None, title="Old OS", status="accepted", note="air-gapped test bench", author="a")
    scans = [scan("s9", "2999-01-01T00:00:00Z", [PLC, PC], [finding(PC, 445, "SMB open")])]
    known = site_knowledge(mem, None, [], scans)
    assert known["fixes_verified"] == [f"{PLC}:502 Modbus open"]
    assert known["fixes_that_did_not_work"] == [f"{PC}:445 SMB open"]
    assert known["accepted_risks"] == [f"{PC} Old OS (reason: air-gapped test bench)"]


# ------------------------------------------------------------------ scheduler
class FakeManager:
    def __init__(self, root: Path):
        self.output_dir = root
        root.mkdir(parents=True, exist_ok=True)
        self.started = []
        self.state = "idle"
        self.n = 0

    def validate(self, scope_text, ticket, authorized):
        if not authorized:
            raise ScanError("Tick the box to confirm you are authorized.")
        if not ticket:
            raise ScanError("Enter the approval / ticket number.")
        return Scope.parse(scope_text)

    def status(self):
        return {"status": self.state}

    def start(self, **kw):
        self.n += 1
        sid = f"2026122{self.n}T020000Z-00000{self.n}"
        (self.output_dir / sid).mkdir()
        meta = {"id": sid, "status": "running", **(kw.get("extra_meta") or {})}
        (self.output_dir / sid / "meta.json").write_text(json.dumps(meta))
        self.started.append(kw)
        return meta

    def finish(self, sid, devices, findings, status="done"):
        d = self.output_dir / sid
        meta = json.loads((d / "meta.json").read_text())
        meta["status"] = status
        (d / "meta.json").write_text(json.dumps(meta))
        (d / "devices.json").write_text(json.dumps(devices))
        (d / "findings.jsonl").write_text("".join(json.dumps(f) + "\n" for f in findings))


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


BODY = {"name": "Nightly", "every": "daily", "at": "02:30", "until": "2027-03-01", "scope": "10.0.0.0/24",
        "ticket": "CHG-9", "authorized": True, "target": "controllers", "profile": "standard"}


def make(tmp_path, t=datetime(2026, 12, 24, 1, 0, tzinfo=TZ)):
    clock = Clock(t)
    mgr = FakeManager(tmp_path / "scans")
    return Scheduler(mgr, clock=clock), mgr, clock


def test_next_run():
    t = datetime(2026, 12, 24, 10, 15, tzinfo=TZ)  # a Thursday
    assert next_run({"every": "daily", "at": "02:30"}, t) == datetime(2026, 12, 25, 2, 30, tzinfo=TZ)
    assert next_run({"every": "daily", "at": "11:00"}, t) == datetime(2026, 12, 24, 11, 0, tzinfo=TZ)
    assert next_run({"every": "hourly", "at": "00:05"}, t) == datetime(2026, 12, 24, 11, 5, tzinfo=TZ)
    assert next_run({"every": "weekly", "at": "03:00", "weekday": 0}, t) == datetime(2026, 12, 28, 3, 0, tzinfo=TZ)
    assert next_run({"every": "weekly", "at": "11:00", "weekday": 3}, t) == datetime(2026, 12, 24, 11, 0, tzinfo=TZ)


@pytest.mark.parametrize("change,message", [
    ({"authorized": False}, "authorized"),
    ({"ticket": ""}, "ticket"),
    ({"until": "2026-01-01"}, "past"),
    ({"until": "2028-06-01"}, "at most"),
    ({"every": "hourly", "profile": "all"}, "too heavy"),
    ({"at": "25:00"}, "HH:MM"),
    ({"name": " "}, "name"),
    ({"target": "toasters"}, "what to look for"),
])
def test_create_validation(tmp_path, change, message):
    sched, _, _ = make(tmp_path)
    with pytest.raises(ScheduleError, match=message):
        sched.create({**BODY, **change}, "alice")


def test_runs_when_due_compares_and_alerts(tmp_path):
    sched, mgr, clock = make(tmp_path)
    s = sched.create(BODY, "alice")
    assert s["next_run"].startswith("2026-12-24T02:30")
    sched.tick()
    assert mgr.started == []                      # not due yet

    clock.t = datetime(2026, 12, 24, 2, 31, tzinfo=TZ)
    mgr.state = "running"
    sched.tick()
    assert mgr.started == []                      # another scan is running: wait
    mgr.state = "idle"
    sched.tick()
    assert len(mgr.started) == 1
    kw = mgr.started[0]
    assert kw["target"] == "controllers" and kw["authorized"] is True and kw["ticket"] == "CHG-9"
    assert "schedule: Nightly" in kw["operator"] and kw["extra_meta"]["schedule_id"] == s["id"]
    first = sched.schedules()[0]
    assert first["next_run"].startswith("2026-12-25T02:30")

    mgr.finish(first["last_scan_id"], [{"ip": PLC, "open_ports": [502]}], [finding(PLC, 502, "Modbus open")])
    sched.tick()
    assert sched.changes()[0]["first_run"] is True

    clock.t = datetime(2026, 12, 25, 2, 31, tzinfo=TZ)
    sched.tick()
    second = sched.schedules()[0]["last_scan_id"]
    mgr.finish(second, [{"ip": PLC, "open_ports": [502, 80]}, {"ip": NEW, "type": "Camera", "open_ports": [554]}],
               [finding(PLC, 80, "Web admin without login")])
    sched.tick()
    change = sched.changes()[0]
    assert [d["ip"] for d in change["new_devices"]] == [NEW]
    assert change["new_ports"] == [{"ip": PLC, "ports": [80]}]
    assert [f["title"] for f in change["new_problems"]] == ["Web admin without login"]
    assert [f["title"] for f in change["fixed_problems"]] == ["Modbus open"]
    assert change["change_count"] == 4 and "1 new device(s)" in change_text(change)
    assert sched.schedules()[0]["last_change_count"] == 4


def test_missed_runs_are_skipped_not_caught_up(tmp_path):
    sched, mgr, clock = make(tmp_path)
    sched.create(BODY, "alice")
    clock.t = datetime(2026, 12, 24, 2, 30, tzinfo=TZ) + GRACE + timedelta(minutes=1)
    sched.tick()
    assert mgr.started == []
    assert sched.changes()[0]["skipped"] is True
    assert sched.schedules()[0]["next_run"].startswith("2026-12-25T02:30")


def test_schedule_stops_when_authorization_ends(tmp_path):
    sched, mgr, clock = make(tmp_path)
    s = sched.create({**BODY, "until": "2026-12-24"}, "alice")
    clock.t = datetime(2026, 12, 25, 2, 31, tzinfo=TZ)
    sched.tick()
    assert mgr.started == []
    after = sched.schedules()[0]
    assert after["enabled"] is False and after["expired"] and "Authorization ended" in after["last_error"]
    with pytest.raises(ScheduleError, match="ended"):
        sched.set_enabled(s["id"], True, "alice")
    with pytest.raises(ScheduleError, match="ended"):
        sched.run_now(s["id"], "alice")
    audit = (mgr.output_dir / "audit.jsonl").read_text()
    assert "schedule_created" in audit and "schedule_expired" in audit


def test_compare_first_run(tmp_path):
    d = tmp_path / "x"
    d.mkdir()
    (d / "devices.json").write_text(json.dumps([{"ip": PLC}]))
    rec = compare(d, None)
    assert rec["first_run"] and rec["devices"] == 1 and rec["change_count"] == 0


# ------------------------------------------------------------------ endpoints
def post(c, url, body=None):
    import re
    html = c.get("/").get_data(as_text=True)
    token = re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)
    return c.post(url, json=body or {}, headers={"X-CSRF-Token": token})


def test_endpoints(tmp_path):
    sched, mgr, _ = make(tmp_path)
    c = create_app(["/nonexistent"], allow_no_auth=True, memory_dir=str(tmp_path / "mem"),
                   scans_dir=str(mgr.output_dir), scheduler=sched).test_client()
    assert post(c, "/api/schedules", {**BODY, "authorized": False}).status_code == 400
    created = post(c, "/api/schedules", BODY).get_json()
    assert c.get("/api/schedules").get_json()["schedules"][0]["id"] == created["id"]
    assert post(c, f"/api/schedules/{created['id']}/pause").get_json()["enabled"] is False
    assert post(c, f"/api/schedules/{created['id']}/run").status_code == 202
    assert post(c, f"/api/schedules/{created['id']}/explode").status_code == 404
    assert post(c, f"/api/schedules/{created['id']}/delete").status_code == 200
    assert c.get("/api/schedules").get_json()["schedules"] == []

    assert post(c, "/api/fixes", {"host": PLC, "port": 502, "title": "Modbus open", "status": "fixed"}).status_code == 201
    data = c.get("/api/fixes").get_json()
    assert data["fixes"][0]["state"] == "pending" and data["summary"]["pending"] == 1
    assert post(c, "/api/fixes", {"host": PLC, "port": 502, "title": "x", "status": "accepted"}).status_code == 400


def test_ask_ai_sees_changes_and_fix_tracking():
    from analyst.assistant import build_context
    changes = [{"created": "2026-12-24T02:40:00Z", "schedule_name": "Nightly",
                "new_devices": [{"ip": NEW}], "new_ports": [{"ip": PLC, "ports": [80]}],
                "new_problems": [{"host": PLC, "title": "Web admin without login"}]},
               {"created": "2026-12-23T02:40:00Z", "schedule_name": "Nightly", "skipped": True, "reason": "console off"}]
    fixes = [{"state": "not_fixed", "host": PC, "port": 445, "title": "SMB open"},
             {"state": "accepted", "host": PLC, "port": None, "title": "Old OS", "note": "test bench"}]
    ctx = build_context(devices=[], changes=changes, fixes=fixes)
    assert ctx["recent_changes"][0]["new_devices"] == [NEW]
    assert ctx["recent_changes"][0]["new_open_ports"] == {PLC: [80]}
    assert ctx["recent_changes"][1]["skipped"] == "console off"
    assert ctx["fix_tracking"]["still_present_after_fix"] == [f"{PC}:445 SMB open"]
    assert ctx["fix_tracking"]["accepted_risks"] == [f"{PLC} Old OS (reason: test bench)"]
    assert build_context(devices=[]) == build_context(devices=[], changes=[], fixes=[])  # stable when empty


# --------------------------------------------------------------- export / weekly report
def test_csv_cells_cannot_run_as_formulas():
    from app import csv_cell
    assert csv_cell('=HYPERLINK("http://x","click")') == '\'=HYPERLINK("http://x","click")'
    assert csv_cell("+cmd") == "'+cmd" and csv_cell("@SUM(A1)") == "'@SUM(A1)" and csv_cell("-2+3") == "'-2+3"
    assert csv_cell("-5") == "-5" and csv_cell(502) == "502" and csv_cell(None) == "" and csv_cell("PLC-1") == "PLC-1"


def test_export_endpoints(tmp_path):
    root = tmp_path / "scans" / "20261224T020000Z-abcdef"
    root.mkdir(parents=True)
    (root / "meta.json").write_text(json.dumps({"id": root.name, "status": "done", "kind": "scan",
                                                "finished": "2026-12-24T02:10:00Z"}))
    (root / "devices.json").write_text(json.dumps([{"ip": PLC, "display_name": "=cmd|' /C calc'!A0",
                                                    "type": "PLC", "open_ports": [502]}]))
    (root / "findings.jsonl").write_text(json.dumps(finding(PLC, 502, "Modbus open")) + "\n")
    c = create_app(["/nonexistent"], allow_no_auth=True, scans_dir=str(tmp_path / "scans"),
                   memory_dir=str(tmp_path / "mem")).test_client()
    dev = c.get("/api/export/devices.csv")
    text = dev.data.decode("utf-8-sig")
    assert dev.headers["Content-Disposition"].startswith('attachment; filename="devices-')
    assert "'=cmd|" in text and ",502," in text
    rows = c.get("/api/export/findings.csv").data.decode("utf-8-sig").splitlines()
    assert rows[0].startswith("IP address,Device name,Port,Severity") and "Modbus open" in rows[1]


def test_weekly_report_runs_once_per_slot(tmp_path):
    sched, _, clock = make(tmp_path, datetime(2026, 12, 28, 6, 0, tzinfo=TZ))  # a Monday
    calls = []
    sched.report_hook = lambda days: calls.append(days) or {"id": "r1", "summary": "ok"}
    sched.set_weekly_report(True, 0, "07:00")
    assert not sched._weekly_report_due(clock())            # before 07:00
    clock.t = datetime(2026, 12, 28, 7, 1, tzinfo=TZ)
    assert sched._weekly_report_due(clock())
    sched._weekly_report(clock())
    assert calls == [7] and not sched._weekly_report_due(clock())   # done for this week
    clock.t = datetime(2026, 12, 29, 7, 1, tzinfo=TZ)
    assert not sched._weekly_report_due(clock())            # Tuesday: nothing due
    clock.t = datetime(2027, 1, 4, 7, 30, tzinfo=TZ)
    assert sched._weekly_report_due(clock())                 # next Monday
    clock.t = datetime(2027, 1, 4, 23, 0, tzinfo=TZ)
    assert not sched._weekly_report_due(clock())             # missed by >12 h: wait for next week
    with pytest.raises(ScheduleError):
        sched.set_weekly_report(True, 9, "07:00")


# ------------------------------------------------------------- rogue devices / windows
def test_rogue_devices_are_flagged(tmp_path):
    prev, cur = tmp_path / "prev", tmp_path / "cur"
    for d in (prev, cur):
        d.mkdir()
    (prev / "devices.json").write_text(json.dumps([{"ip": PLC, "vendor": "Schneider Electric", "open_ports": [502]}]))
    (cur / "devices.json").write_text(json.dumps([
        {"ip": PLC, "vendor": "Schneider Electric", "open_ports": [502]},
        {"ip": "10.0.0.50", "vendor": "Ubiquiti Inc", "open_ports": [22, 443]},           # an access point
        {"ip": "10.0.0.51", "vendor": "Schneider Electric", "open_ports": [502]},          # known maker, listed
        {"ip": "10.0.0.52", "vendor": "Raspberry Pi Trading Ltd", "open_ports": [22]}]))   # new maker
    rec = compare(cur, prev, inventory={PLC: {}, "10.0.0.51": {}, "10.0.0.50": {}, "10.0.0.52": {}})
    by_ip = {d["ip"]: d.get("rogue", []) for d in rec["new_devices"]}
    assert any("Wi-Fi access point" in r for r in by_ip["10.0.0.50"])
    assert by_ip["10.0.0.51"] == []
    assert by_ip["10.0.0.52"] == ["network-card maker never seen here before: Raspberry Pi Trading Ltd"]
    assert rec["rogue_devices"] == 2 and "ROGUE DEVICE 10.0.0.50" in change_text({"schedule_name": "N", **rec})
    rec2 = compare(cur, prev, inventory={PLC: {}})
    assert "not in the asset inventory" in {d["ip"]: d.get("rogue", []) for d in rec2["new_devices"]}["10.0.0.51"]


def test_maintenance_windows_block_runs(tmp_path):
    sched, mgr, clock = make(tmp_path)
    with pytest.raises(ScheduleError):
        sched.set_windows([{"days": [], "from": "06:00", "to": "22:00"}], "alice")
    sched.set_windows([{"days": [3], "from": "02:00", "to": "04:00", "label": "Batch run"},
                       {"days": [4], "from": "22:00", "to": "06:00"}], "alice")
    assert sched.blocked(datetime(2026, 12, 24, 2, 30, tzinfo=TZ))["label"] == "Batch run"   # Thursday
    assert sched.blocked(datetime(2026, 12, 26, 5, 0, tzinfo=TZ))                            # Sat morning, after Fri 22:00
    assert not sched.blocked(datetime(2026, 12, 24, 4, 0, tzinfo=TZ))
    with pytest.raises(ScheduleError, match="production-critical"):
        sched.create(BODY, "alice")                     # 02:30 on Thursday is inside the window
    s = sched.create({**BODY, "at": "05:00"}, "alice")
    sched._update(s["id"], lambda x: x.update(next_run="2026-12-24T02:30+01:00"))
    clock.t = datetime(2026, 12, 24, 2, 31, tzinfo=TZ)
    sched.tick()
    assert mgr.started == [] and "production-critical" in sched.changes()[0]["reason"]
    sched.set_weekly_report(True, 0, "07:00")
    assert len(sched.windows()) == 2                    # saving report settings keeps the windows
