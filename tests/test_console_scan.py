"""The console's "Scan now" button: checks and a real end-to-end scan run."""
import re
import socket
import sys
import time
from pathlib import Path

import pytest

from app import create_app
from scan_runner import ScanError, ScanManager

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def listener():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        yield sock.getsockname()[1]


@pytest.fixture
def manager(tmp_path, listener):
    return ScanManager(str(tmp_path / "scans"), "127.0.0.0/8", scanner_home=str(ROOT),
                       default_scope="127.0.0.1", ports=str(listener), max_seconds=60)


@pytest.fixture
def client(manager):
    return create_app(["/nonexistent"], allow_no_auth=True, scan_manager=manager).test_client()


def csrf(client):
    html = client.get("/").get_data(as_text=True)
    return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)


def post(client, path, body=None, token=None):
    return client.post(path, json=body or {}, headers={"X-CSRF-Token": token or csrf(client)})


GOOD = {"scope": "127.0.0.1", "ticket": "CHG-42", "authorized": True, "gentle": False, "modbus_probe": False}


def wait_done(client, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        status = client.get("/api/scan/status").get_json()
        if status["status"] != "running":
            return status
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


def test_meta_reports_scan_enabled(client):
    scan = client.get("/api/meta").get_json()["scan"]
    assert scan["enabled"] and scan["allowed_scopes"] == "127.0.0.0/8" and scan["default_scope"] == "127.0.0.1"


def test_post_without_csrf_token_rejected(client):
    resp = client.post("/api/scan", json=GOOD)
    assert resp.status_code == 403
    assert client.get("/api/scan/status").get_json() == {"status": "idle"}


@pytest.mark.parametrize("change,message", [
    ({"authorized": False}, "authorized"),
    ({"authorized": "yes"}, "authorized"),   # must be literally true
    ({"ticket": ""}, "ticket"),
    ({"ticket": "x; rm -rf /"}, "ticket"),
    ({"scope": "10.0.0.0/24"}, "outside"),
    ({"scope": "not-an-ip"}, "not valid"),
])
def test_start_refused_when_checks_fail(client, change, message):
    resp = post(client, "/api/scan", {**GOOD, **change})
    assert resp.status_code == 400
    assert message in resp.get_json()["error"]
    assert client.get("/api/scan/status").get_json() == {"status": "idle"}


def test_scan_runs_end_to_end(client, listener):
    resp = post(client, "/api/scan", GOOD)
    assert resp.status_code == 202
    scan_id = resp.get_json()["id"]

    status = wait_done(client)
    assert status["status"] == "done", status.get("log")
    assert status["summary"]["hosts"] == 1
    assert any("Discovery complete" in line for line in status["log"])

    results = client.get(f"/api/scan/{scan_id}").get_json()
    assert results["scan"]["ticket"] == "CHG-42" and results["scan"]["operator"] == "lab-user"
    assert results["scan"]["profile"] == "standard"
    assert any(f["port"] == listener for f in results["findings"])
    assert [d["ip"] for d in results["devices"]] == ["127.0.0.1"]
    assert results["devices"][0]["services"][0]["port"] == listener

    report = client.get(f"/api/scan/{scan_id}/report")
    assert report.status_code == 200 and b"CHG-42" in report.data
    assert "attachment" in report.headers["Content-Disposition"]

    history = client.get("/api/scan/history").get_json()
    assert history[0]["id"] == scan_id and history[0]["status"] == "done"


def test_invalid_profile_refused(client):
    resp = post(client, "/api/scan", {**GOOD, "profile": "everything"})
    assert resp.status_code == 400 and "Standard, Thorough or All ports" in resp.get_json()["error"]


def test_vulndb_disabled_without_cache_path(client):
    assert client.get("/api/vulndb").status_code == 403


def test_vulndb_update_button(tmp_path, monkeypatch):
    import json
    import sys

    import scan_runner
    cache = tmp_path / "db" / "cve_cache.json"
    meta = tmp_path / "db" / "cve_cache.meta.json"
    real_popen = scan_runner.subprocess.Popen
    seen = {}

    def fake_popen(cmd, **kw):  # stand-in for the real download
        seen["cmd"] = cmd
        script = (f"import json, os; os.makedirs({str(cache.parent)!r}, exist_ok=True); "
                  f"open({str(cache)!r}, 'w').write('{{}}'); "
                  f"open({str(meta)!r}, 'w').write(json.dumps({{'generated': '2026-11-23T00:00:00Z', "
                  f"'cves': 4210, 'kev': 1250, 'oui': 38000}})); print('NVD query 1/1')")
        return real_popen([sys.executable, "-c", script], **kw)

    monkeypatch.setattr(scan_runner.subprocess, "Popen", fake_popen)
    m = ScanManager(str(tmp_path / "scans"), "127.0.0.0/8", scanner_home=str(ROOT), cve_cache=str(cache),
                    detect=lambda: [])
    c = create_app(["/nonexistent"], allow_no_auth=True, scan_manager=m).test_client()
    assert c.get("/api/vulndb").get_json()["exists"] is False
    assert post(c, "/api/vulndb/update").status_code == 202
    assert seen["cmd"][2:6] == ["scanner.cve_feed", "update", "--common", "--oui"]
    deadline = time.time() + 15
    while c.get("/api/vulndb").get_json()["job"]["status"] == "running" and time.time() < deadline:
        time.sleep(0.1)
    status = c.get("/api/vulndb").get_json()
    assert status["job"]["status"] == "done" and status["exists"] and status["cves"] == 4210
    assert m.config()["cve_cache"] is True
    json.loads(cache.read_text())


def test_audit_log_written(client, manager):
    post(client, "/api/scan", GOOD)
    wait_done(client)
    audit = (manager.output_dir / "audit.jsonl").read_text().splitlines()
    assert len(audit) == 2 and "CHG-42" in audit[0]


def test_unknown_or_malicious_scan_id(client):
    assert client.get("/api/scan/..%2F..%2Fetc").status_code == 404
    assert client.get("/api/scan/20261123T000000Z-abcdef").status_code == 404


def test_cancel_when_idle(client):
    resp = post(client, "/api/scan/cancel")
    assert resp.status_code == 409


def test_one_scan_at_a_time_and_cancel(tmp_path, monkeypatch):
    import scan_runner
    real_popen = scan_runner.subprocess.Popen
    # Stand-in for a long scan: a process that just sleeps.
    monkeypatch.setattr(scan_runner.subprocess, "Popen", lambda cmd, **kw: real_popen([sys.executable, "-c", "import time; time.sleep(30)"], **kw))
    m = ScanManager(str(tmp_path / "s"), "127.0.0.0/8", scanner_home=str(ROOT))

    m.start(scope_text="127.0.0.1", ticket="T-1", authorized=True, operator="a")
    with pytest.raises(ScanError) as exc:
        m.start(scope_text="127.0.0.1", ticket="T-2", authorized=True, operator="a")
    assert exc.value.status == 409

    assert m.cancel()["status"] == "cancelled"
    deadline = time.time() + 10
    while m.status().get("finished") is None and time.time() < deadline:
        time.sleep(0.1)
    status = m.status()
    assert status["status"] == "cancelled" and status["finished"]
    assert m.history()[0]["status"] == "cancelled"


def _auto(tmp_path, detected):
    import ipaddress
    return ScanManager(str(tmp_path / "auto"), "auto", scanner_home=str(ROOT),
                       detect=lambda: [ipaddress.ip_network(n) for n in detected])


def test_auto_mode_suggests_the_network_it_is_on(tmp_path):
    m = _auto(tmp_path, ["192.168.7.0/24"])
    cfg = m.config()
    assert cfg["default_scope"] == "192.168.7.0/24"
    assert cfg["detected_networks"] == ["192.168.7.0/24"]
    assert "private network" in cfg["allowed_scopes"]


@pytest.mark.parametrize("scope", ["10.20.30.0/24", "172.31.5.9", "192.168.50.0/24, 10.1.1.1"])
def test_auto_mode_accepts_any_private_network(tmp_path, scope):
    m = _auto(tmp_path, ["192.168.7.0/24"])
    assert m.validate(scope, "CHG-1", True)


@pytest.mark.parametrize("scope", ["8.8.8.8", "1.1.1.0/24", "192.168.7.0/24, 8.8.4.4"])
def test_auto_mode_refuses_public_addresses(tmp_path, scope):
    m = _auto(tmp_path, ["192.168.7.0/24"])
    with pytest.raises(ScanError) as exc:
        m.validate(scope, "CHG-1", True)
    assert "public internet address" in str(exc.value)


def test_auto_mode_allows_a_directly_connected_public_network(tmp_path):
    m = _auto(tmp_path, ["203.0.113.0/28"])  # e.g. a site that uses public addressing internally
    assert m.validate("203.0.113.5", "CHG-1", True)
    assert m.config()["default_scope"] == "203.0.113.0/28"


def test_oversized_detected_network_is_not_suggested(tmp_path):
    m = _auto(tmp_path, ["10.0.0.0/8"])
    assert m.config()["default_scope"] == ""
    with pytest.raises(ScanError):  # the /16 size guard still applies when typed in
        m.validate("10.0.0.0/8", "CHG-1", True)


def test_admin_can_narrow_allowed_networks(tmp_path):
    m = ScanManager(str(tmp_path / "n"), "10.20.30.0/24", scanner_home=str(ROOT), detect=lambda: [])
    assert m.validate("10.20.30.7", "CHG-1", True)
    with pytest.raises(ScanError) as exc:
        m.validate("10.20.31.7", "CHG-1", True)
    assert "outside" in str(exc.value)


def test_loopback_refused_with_a_clear_reason(tmp_path):
    from scan_runner import ScanError, ScanManager
    manager = ScanManager(str(tmp_path), "auto", scanner_home=str(tmp_path), detect=lambda: [])
    with pytest.raises(ScanError, match="not a network of devices"):
        manager.validate("127.0.0.1", "CHG-1", True)
    with pytest.raises(ScanError, match="public internet"):
        manager.validate("8.8.8.8", "CHG-1", True)
