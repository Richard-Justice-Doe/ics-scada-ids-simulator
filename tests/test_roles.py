"""User roles: viewer / engineer / admin, enforced by the server for every request."""
import base64
import re

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from users import UserStore, required_role

ADMIN_PW = "admin-password-123"


def basic(name, pw):
    return {"Authorization": "Basic " + base64.b64encode(f"{name}:{pw}".encode()).decode()}


@pytest.fixture
def client(tmp_path):
    app = create_app(["/nonexistent"], user="boss", password_hash=generate_password_hash(ADMIN_PW),
                     users_file=str(tmp_path / "users.json"), memory_dir=str(tmp_path / "mem"))
    return app.test_client()


def post(c, auth, url, body=None):
    page = c.get("/", headers=auth).get_data(as_text=True)
    token = re.search(r'name="csrf-token" content="([^"]+)"', page).group(1)
    return c.post(url, json=body or {}, headers={**auth, "X-CSRF-Token": token})


def test_required_roles():
    assert required_role("GET", "/api/devices") == "viewer"
    assert required_role("GET", "/api/ai/training-data") == "engineer"
    assert required_role("POST", "/api/ask") == "viewer"
    assert required_role("POST", "/api/scan") == "engineer"
    assert required_role("POST", "/api/fixes") == "engineer"
    assert required_role("POST", "/api/schedules") == "admin"
    assert required_role("POST", "/api/schedules/abc/run") == "engineer"
    assert required_role("POST", "/api/schedules/abc/delete") == "admin"
    assert required_role("POST", "/api/users") == "admin"


def test_roles_end_to_end(client):
    admin = basic("boss", ADMIN_PW)
    assert client.get("/api/meta").status_code == 401
    assert client.get("/api/meta", headers=basic("boss", "wrong-password")).status_code == 401
    assert client.get("/api/meta", headers=admin).get_json()["role"] == "admin"

    assert post(client, admin, "/api/users", {"name": "vic", "role": "viewer", "password": "short"}).status_code == 400
    assert post(client, admin, "/api/users", {"name": "vic", "role": "viewer", "password": "viewer-password-1"}).status_code == 201
    assert post(client, admin, "/api/users", {"name": "eng", "role": "engineer", "password": "engineer-password"}).status_code == 201
    viewer, engineer = basic("vic", "viewer-password-1"), basic("eng", "engineer-password")

    assert client.get("/api/meta", headers=viewer).get_json()["role"] == "viewer"
    assert client.get("/api/devices", headers=viewer).status_code == 200
    fix = {"host": "10.0.0.1", "port": 502, "title": "Modbus open", "status": "fixed"}
    r = post(client, viewer, "/api/fixes", fix)
    assert r.status_code == 403 and "viewer" in r.get_json()["error"]
    assert post(client, viewer, "/api/notes", {"text": "x"}).status_code == 403
    assert client.get("/api/ai/training-data", headers=viewer).status_code == 403

    assert post(client, engineer, "/api/fixes", fix).status_code == 201
    assert post(client, engineer, "/api/users", {"name": "x1", "role": "admin", "password": "p" * 12}).status_code == 403
    assert client.get("/api/users", headers=engineer).status_code == 403

    # role change keeps the password; deleting works; the built-in admin is protected
    assert post(client, admin, "/api/users", {"name": "vic", "role": "engineer"}).status_code == 201
    assert client.get("/api/meta", headers=viewer).get_json()["role"] == "engineer"
    assert post(client, admin, "/api/users/boss/delete").status_code == 400
    assert post(client, admin, "/api/users/vic/delete").status_code == 200
    assert client.get("/api/meta", headers=viewer).status_code == 401
    names = [u["name"] for u in client.get("/api/users", headers=admin).get_json()["users"]]
    assert names == ["boss", "eng"]


def test_users_file_holds_hashes_only(tmp_path):
    store = UserStore(str(tmp_path / "u.json"), admin_user="boss", admin_hash=generate_password_hash(ADMIN_PW))
    store.save("ann", "viewer", "a-very-long-password", "boss")
    text = (tmp_path / "u.json").read_text()
    assert "a-very-long-password" not in text and "password_hash" in text
    assert store.authenticate("ann", "a-very-long-password") == "viewer"
    assert store.authenticate("ann", "nope") is None and store.authenticate("nobody", "x") is None
