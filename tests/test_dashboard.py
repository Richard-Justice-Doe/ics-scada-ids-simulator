"""Dashboard auth, headers and counts (monitor/app.py)."""
import base64
import json

import pytest
from werkzeug.security import generate_password_hash

from app import create_app


def _auth(user, password):
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


@pytest.fixture
def client(tmp_path):
    path = tmp_path / "alerts.jsonl"
    with open(path, "w", encoding="utf-8") as f:
        for i in range(250):
            f.write(json.dumps({"timestamp": f"2026-11-23T10:{i // 60:02d}:{i % 60:02d}Z",
                                "alert_type": "FLOOD" if i % 2 else "UNAUTHORIZED_WRITE",
                                "severity": "HIGH", "source_ip": "10.0.0.9", "dest_ip": "10.0.0.10",
                                "details": "<script>alert(1)</script>"}) + "\n")
        f.write("not json\n")
    app = create_app([str(path)], user="soc", password_hash=generate_password_hash("correct horse battery"))
    return app.test_client()


def test_requires_login(client):
    assert client.get("/").status_code == 401
    assert client.get("/", headers=_auth("soc", "wrong")).status_code == 401
    assert client.get("/", headers=_auth("other", "correct horse battery")).status_code == 401


def test_page_with_login_escapes_and_sets_headers(client):
    resp = client.get("/", headers=_auth("soc", "correct horse battery"))
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body and "&lt;script&gt;" in body
    assert "default-src 'none'" in resp.headers["Content-Security-Policy"]


def test_api_totals_are_not_capped(client):
    data = client.get("/api/alerts?limit=10", headers=_auth("soc", "correct horse battery")).get_json()
    assert data["total"] == 250 and len(data["alerts"]) == 10
    assert data["by_severity"]["HIGH"] == 250
    assert data["alerts"][0]["timestamp"] > data["alerts"][-1]["timestamp"]  # newest first


def test_healthz_without_auth(client):
    assert client.get("/healthz").status_code == 200


def test_refuses_to_build_without_credentials():
    with pytest.raises(ValueError):
        create_app(["/nonexistent"])
