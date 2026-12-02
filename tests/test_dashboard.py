"""Console auth, headers, alert API (monitor/app.py)."""
import base64
import json
import re

import pytest
from werkzeug.security import generate_password_hash

from app import ALERT_INFO, create_app

PASSWORD = "correct horse battery"


def _auth(user="soc", password=PASSWORD):
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


@pytest.fixture
def alerts_file(tmp_path):
    path = tmp_path / "alerts.jsonl"
    with open(path, "w", encoding="utf-8") as f:
        for i in range(250):
            f.write(json.dumps({"timestamp": f"2026-11-23T10:{i // 60:02d}:{i % 60:02d}Z",
                                "alert_type": "FLOOD" if i % 2 else "UNAUTHORIZED_WRITE",
                                "severity": "HIGH", "source_ip": "10.0.0.9", "dest_ip": "10.0.0.10",
                                "details": "<script>alert(1)</script>"}) + "\n")
        f.write("not json\n")
    return path


@pytest.fixture
def client(alerts_file, tmp_path):
    (tmp_path / "baseline.json").write_text(json.dumps({"devices": ["a", "b"], "talkers": ["a>b"]}))
    app = create_app([str(alerts_file)], user="soc", password_hash=generate_password_hash(PASSWORD),
                     baseline_path=str(tmp_path / "baseline.json"), site_name="Plant A")
    return app.test_client()


def test_requires_login(client):
    assert client.get("/").status_code == 401
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/", headers=_auth(password="wrong")).status_code == 401
    assert client.get("/", headers=_auth(user="other")).status_code == 401


def test_page_shell_and_security_headers(client):
    resp = client.get("/", headers=_auth())
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "Plant A" in body and 'name="csrf-token"' in body
    assert "<script>alert(1)</script>" not in body  # data is never rendered server-side
    csp = resp.headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "unsafe-inline" not in csp


def test_static_assets_served(client):
    assert client.get("/ui/app.js", headers=_auth()).status_code == 200
    assert client.get("/ui/app.css", headers=_auth()).status_code == 200


def test_api_totals_and_baseline(client):
    data = client.get("/api/alerts?limit=10", headers=_auth()).get_json()
    assert data["total"] == 250 and len(data["alerts"]) == 10
    assert data["by_severity"]["HIGH"] == 250
    assert data["alerts"][0]["timestamp"] > data["alerts"][-1]["timestamp"]  # newest first
    assert data["baseline"] == {"mode": "enforcing", "devices": 2, "conversations": 1, "saved": None}


def test_meta_explains_alerts_and_scan_disabled(client):
    meta = client.get("/api/meta", headers=_auth()).get_json()
    assert meta["user"] == "soc"
    assert meta["alert_info"]["HONEYPOT_TOUCH"]["action"]
    assert meta["scan"]["enabled"] is False and "turned off" in meta["scan"]["reason"]


def test_every_engine_alert_type_has_an_explanation():
    import inspect
    import re

    import canary
    import engine
    source = inspect.getsource(engine) + inspect.getsource(canary)
    emitted = set(re.findall(r'"([A-Z][A-Z_]{3,})", "(?:CRITICAL|HIGH|MEDIUM|LOW|INFO)"', source))
    emitted |= {"NEW_DEVICE", "NEW_TALKER", "NEW_FUNCTION_CODE", "SURICATA"}
    assert emitted - set(ALERT_INFO) == set()


def test_scan_endpoints_disabled(client):
    token = _csrf(client)
    resp = client.post("/api/scan", json={}, headers={**_auth(), "X-CSRF-Token": token})
    assert resp.status_code == 403 and "turned off" in resp.get_json()["error"]


def test_learning_status_when_no_baseline(alerts_file, tmp_path):
    app = create_app([str(alerts_file)], allow_no_auth=True, baseline_path=str(tmp_path / "missing.json"))
    assert app.test_client().get("/api/alerts").get_json()["baseline"] == {"mode": "learning"}


def test_healthz_without_auth(client):
    assert client.get("/healthz").status_code == 200


def test_refuses_to_build_without_credentials():
    with pytest.raises(ValueError):
        create_app(["/nonexistent"])


def _csrf(client):
    body = client.get("/", headers=_auth()).get_data(as_text=True)
    return re.search(r'name="csrf-token" content="([^"]+)"', body).group(1)


# ------------------------------------------------------------ incidents
def test_incidents_tab_disabled_without_path(client):
    body = client.get("/api/incidents", headers=_auth()).get_json()
    assert body == {"enabled": False, "total": 0, "incidents": []}


def test_incidents_newest_first_and_latest_line_wins(alerts_file, tmp_path):
    path = tmp_path / "incidents.jsonl"
    rows = [{"id": "INC-a", "end": "2026-11-23T10:00:00Z", "analysis": {"summary": "old"}},
            {"id": "INC-b", "end": "2026-11-23T11:00:00Z", "analysis": {"summary": "<b>x</b>"}},
            {"id": "INC-a", "end": "2026-11-23T10:00:00Z", "analysis": {"summary": "new"}}]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows) + "garbage\n", encoding="utf-8")
    app = create_app([str(alerts_file)], allow_no_auth=True, incidents_path=str(path))
    body = app.test_client().get("/api/incidents").get_json()
    assert body["enabled"] is True and body["total"] == 2
    assert [i["id"] for i in body["incidents"]] == ["INC-b", "INC-a"]
    assert body["incidents"][1]["analysis"]["summary"] == "new"


def test_incidents_requires_login(alerts_file, tmp_path):
    app = create_app([str(alerts_file)], user="soc", password_hash=generate_password_hash(PASSWORD),
                     incidents_path=str(tmp_path / "missing.jsonl"))
    assert app.test_client().get("/api/incidents").status_code == 401
