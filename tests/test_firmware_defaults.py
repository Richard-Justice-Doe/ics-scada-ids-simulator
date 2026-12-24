"""Default-password risk (read-only, from scan evidence) and firmware tracking across scans."""
import json
from datetime import datetime, timezone

from analyst.fixguide import guide_for
from scanner.defaults import FAMILIES, default_credential_findings
from scanner.discover import Host
from shared import firmware


def host(**kw):
    return Host(ip="10.0.0.5", **kw)


def test_default_password_risk_from_evidence():
    h = host(open_ports={80: "http", 4001: "moxa"}, services={80: {"title": "NPort Web Console"}})
    [f] = default_credential_findings(h)
    assert f.title == "Default password risk: Moxa NPort / serial device server" and f.severity == "MEDIUM"
    assert f.evidence == {"family": "moxa-nport", "matched": "nport", "where": "title on port 80"}
    assert "did not try to log in" in f.detail
    assert guide_for(f.to_dict() if hasattr(f, "to_dict") else {"title": f.title, "port": f.port})


def test_default_password_needs_reachable_management_port_and_evidence():
    # SCALANCE identified, but none of its management ports is open: nothing to log in to
    assert default_credential_findings(host(open_ports={161: "snmp"}, services={161: {"product": "SCALANCE X"}})) == []
    assert default_credential_findings(host(open_ports={80: "http"}, services={80: {"title": "Welcome"}})) == []
    assert default_credential_findings(host()) == []
    # maker alone is enough when the family has no port restriction
    [f] = default_credential_findings(host(open_ports={80: "http"}), vendor="Hangzhou Hikvision Digital Technology")
    assert f.evidence["where"] == "network-card maker"


def test_no_passwords_in_the_module():
    text = json.dumps(FAMILIES).lower()
    for word in ("admin/admin", "12345", "ubnt/ubnt", "raspberry\"", "password:"):
        assert word not in text


def scan(sid, finished, records, kind="scan"):
    return {"meta": {"id": sid, "finished": finished, "kind": kind}, "devices": records, "findings": []}


def plc(version, ip="10.0.0.10"):
    return {"ip": ip, "ics_identity": {"VendorName": "Schneider Electric", "ProductCode": "BMX P34 2020",
                                       "MajorMinorRevision": version}}


def test_firmware_history_and_changes():
    scans = [scan("s3", "2026-12-20T00:00:00Z", [plc("v3.20")]),
             scan("s2", "2026-12-10T00:00:00Z", [plc("v3.10")]),
             scan("cap", "2026-12-05T00:00:00Z", [plc("v9.99")], kind="capture"),   # captures do not count
             scan("s1", "2026-12-01T00:00:00Z", [plc("v3.10")])]
    h = firmware.history(scans)["10.0.0.10"]
    assert h["version"] == "v3.20" and h["since"] == "2026-12-20T00:00:00Z"
    assert h["changes"] == [{"from": "v3.10", "to": "v3.20", "at": "2026-12-20T00:00:00Z"}]
    assert firmware.changes_between({"10.0.0.10": plc("v3.10")}, {"10.0.0.10": plc("v3.20")}) == [
        {"ip": "10.0.0.10", "from": "v3.10", "to": "v3.20", "model": "BMX P34 2020"}]


def test_firmware_behind_site_target(tmp_path):
    site = tmp_path / "site.toml"
    site.write_text('[[firmware]]\nmodel = "BMX P34"\nlatest = "3.30"\n', encoding="utf-8")
    devices = [{"ip": "10.0.0.10"}, {"ip": "10.0.0.11"}]
    scans = [scan("s1", "2026-12-01T00:00:00Z", [plc("v3.20"), plc("v3.30", "10.0.0.11")])]
    firmware.annotate(devices, scans, firmware.load_targets(str(site)),
                      now=datetime(2026, 12, 24, tzinfo=timezone.utc))
    assert devices[0]["firmware"]["behind"] is True and devices[0]["firmware"]["unchanged_days"] == 23
    assert devices[1]["firmware"]["behind"] is False
    assert firmware.is_behind("rev A", "3.0") is None


def test_scheduled_scan_reports_firmware_change(tmp_path):
    from scheduler import change_text, compare
    prev, cur = tmp_path / "p", tmp_path / "c"
    for d, v in ((prev, "v3.10"), (cur, "v3.20")):
        d.mkdir()
        (d / "devices.json").write_text(json.dumps([plc(v)]))
    rec = compare(cur, prev)
    assert rec["firmware_changes"][0]["to"] == "v3.20" and rec["change_count"] == 1
    assert "FIRMWARE CHANGED 10.0.0.10: v3.10 -> v3.20" in change_text({"schedule_name": "N", **rec})
