"""Merged device list (shared/device_inventory.py) and the console's /api/devices and /api/reviews."""
import json

from device_inventory import build_devices, finished_scans, load_assets, network_devices, summarize_devices

BASELINE = {"saved": "2026-11-23T09:00:00Z", "devices": ["10.0.0.10", "10.0.0.5"],
            "talkers": ["10.0.0.5>10.0.0.10"], "functions": []}


def _scan(scan_id, finished, devices, findings, status="done"):
    return {"meta": {"id": scan_id, "status": status, "finished": finished, "scope": "10.0.0.0/24"},
            "devices": devices, "findings": findings}


def _finding(host, sev, title, port=502, **evidence):
    return {"host": host, "port": port, "severity": sev, "title": title, "detail": "d",
            "recommendation": "r", "evidence": evidence}


def _by_ip(devices):
    return {d["ip"]: d for d in devices}


def test_merges_sensor_scan_and_inventory():
    scan = _scan("20261123T100000Z-aaaaaa", "2026-11-23T10:00:00Z",
                 [{"ip": "10.0.0.10", "type": "PLC", "vendor": "Schneider", "open_ports": [502],
                   "services": [{"port": 502, "service": "Modbus/TCP", "product": None}], "ics_identity": {"VendorName": "X"}},
                  {"ip": "10.0.0.99", "type": "Windows PC", "open_ports": [445, 3389], "services": []}],
                 [_finding("10.0.0.10", "CRITICAL", "CVE-2021-22779 [KEV]", cve="CVE-2021-22779", kev=True),
                  _finding("10.0.0.99", "MEDIUM", "Unknown device (not in inventory)", port=445)])
    devices = build_devices(baseline=BASELINE, scans=[scan],
                            alerts=[{"timestamp": "2026-11-23T11:00:00Z", "alert_type": "FLOOD",
                                     "source_ip": "10.0.0.77", "dest_ip": "10.0.0.10"}],
                            assets={"10.0.0.10": {"name": "PLC-1"}, "10.0.0.5": {"name": "HMI-1"},
                                    "10.0.0.6": {"name": "ENG-1"}})
    d = _by_ip(devices)
    plc = d["10.0.0.10"]
    assert plc["name"] == "PLC-1" and plc["seen_by"] == ["inventory", "scan", "sensor"]
    assert plc["cves"] == ["CVE-2021-22779"] and plc["kev"] and plc["worst"] == "CRITICAL"
    assert plc["talks_to"] == ["10.0.0.5"] and plc["vendor"] == "Schneider"
    assert plc["first_seen"] == "2026-11-23T09:00:00Z" and plc["last_seen"] == "2026-11-23T11:00:00Z"
    # Seen by the scan or the sensor but not listed: unknown.
    assert d["10.0.0.99"]["unknown"] and d["10.0.0.77"]["unknown"]
    assert d["10.0.0.77"]["alerts"] == {"FLOOD": 1} and d["10.0.0.77"]["scan_id"] is None
    # Listed but never observed.
    assert d["10.0.0.6"]["not_seen"] and not d["10.0.0.6"]["unknown"]
    assert devices[0]["ip"] == "10.0.0.10"  # most at risk first
    s = summarize_devices(devices)
    assert s == {"total": 5, "unknown": 2, "with_high_risk": 1, "kev": 1, "never_scanned": 2, "not_seen": 1}


def test_newest_scan_describes_each_device():
    old = _scan("20261101T000000Z-aaaaaa", "2026-11-01T00:00:00Z", [{"ip": "10.0.0.10", "open_ports": [502, 80]}],
                [_finding("10.0.0.10", "HIGH", "old problem")])
    new = _scan("20261123T000000Z-bbbbbb", "2026-11-23T00:00:00Z", [{"ip": "10.0.0.10", "open_ports": [502]}], [])
    d = build_devices(scans=[new, old])[0]
    assert d["open_ports"] == [502] and d["findings"] == [] and d["scan_id"] == "20261123T000000Z-bbbbbb"


def test_no_inventory_means_nothing_is_unknown():
    assert not build_devices(baseline=BASELINE)[0]["unknown"]


def test_ignores_bad_addresses_and_status_alerts():
    devices = build_devices(baseline={"devices": ["not-an-ip", "10.0.0.1"], "talkers": ["x>y"]},
                            alerts=[{"alert_type": "BASELINE_LEARNED", "source_ip": "10.0.0.2", "dest_ip": "-"},
                                    {"alert_type": "FLOOD", "source_ip": "-", "dest_ip": "<b>"}])
    assert [d["ip"] for d in devices] == ["10.0.0.1"]


def _write_scan(root, scan_id, status="done", devices=(), findings=()):
    path = root / scan_id
    path.mkdir(parents=True)
    (path / "meta.json").write_text(json.dumps({"id": scan_id, "status": status, "finished": "2026-11-23T10:00:00Z"}))
    (path / "devices.json").write_text(json.dumps(list(devices)))
    (path / "findings.jsonl").write_text("".join(json.dumps(f) + "\n" for f in findings) + "{broken")


def test_finished_scans_reads_only_done_scans_newest_first(tmp_path):
    _write_scan(tmp_path, "20261101T000000Z-aaaaaa", devices=[{"ip": "10.0.0.1"}])
    _write_scan(tmp_path, "20261123T000000Z-bbbbbb", devices=[{"ip": "10.0.0.2"}],
                findings=[_finding("10.0.0.2", "HIGH", "x")])
    _write_scan(tmp_path, "20261124T000000Z-cccccc", status="running")
    (tmp_path / "not-a-scan").mkdir()
    scans = finished_scans(str(tmp_path))
    assert [s["meta"]["id"] for s in scans] == ["20261123T000000Z-bbbbbb", "20261101T000000Z-aaaaaa"]
    assert len(scans[0]["findings"]) == 1
    assert finished_scans(str(tmp_path / "missing")) == []


def test_load_assets_and_missing_files(tmp_path):
    inv = tmp_path / "site.toml"
    inv.write_text('[[assets]]\nip = "10.0.0.10"\nname = "PLC-1"\ncpe = "cpe:2.3:o:x:y:1"\n\n'
                   '[[assets]]\nip = "bogus"\n', encoding="utf-8")
    assert load_assets(str(inv)) == {"10.0.0.10": {"name": "PLC-1", "cpe": "cpe:2.3:o:x:y:1"}}
    assert load_assets(str(tmp_path / "nope.toml")) == {} and load_assets(None) == {}
    assert network_devices(baseline_path=str(tmp_path / "none.json"), scans_dir=str(tmp_path / "none")) == []


# ------------------------------------------------------------------ console
def test_devices_and_reviews_api(tmp_path):
    from app import create_app
    scans = tmp_path / "scans"
    _write_scan(scans, "20261123T000000Z-bbbbbb", devices=[{"ip": "10.0.0.2", "open_ports": [502]}],
                findings=[_finding("10.0.0.2", "HIGH", "<script>x</script>")])
    inv = tmp_path / "inv.toml"
    inv.write_text('[[assets]]\nip = "10.0.0.1"\nname = "PLC"\n', encoding="utf-8")
    reviews = tmp_path / "reviews.jsonl"
    reviews.write_text(json.dumps({"id": "a", "generated": "2026-11-23T01:00:00Z", "overview": "old"}) + "\n"
                       + json.dumps({"id": "b", "generated": "2026-11-23T02:00:00Z", "overview": "new"}) + "\n")
    alerts = tmp_path / "alerts.jsonl"
    alerts.write_text("")
    client = create_app([str(alerts)], allow_no_auth=True, inventory_path=str(inv), scans_dir=str(scans),
                        reviews_path=str(reviews)).test_client()
    body = client.get("/api/devices").get_json()
    assert body["summary"]["total"] == 2 and body["summary"]["unknown"] == 1
    assert {d["ip"] for d in body["devices"]} == {"10.0.0.1", "10.0.0.2"}
    assert [r["id"] for r in client.get("/api/reviews").get_json()["reviews"]] == ["b", "a"]


def test_devices_api_without_any_source(tmp_path):
    from app import create_app
    alerts = tmp_path / "alerts.jsonl"
    alerts.write_text("")
    client = create_app([str(alerts)], allow_no_auth=True).test_client()
    assert client.get("/api/devices").get_json()["summary"]["total"] == 0
    assert client.get("/api/reviews").get_json() == {"enabled": False, "reviews": []}
