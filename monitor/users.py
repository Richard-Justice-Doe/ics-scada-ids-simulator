"""
Console users and roles.

    viewer    sees everything and can ask the AI; changes nothing
    engineer  also scans, analyses captures, marks fixes, writes notes, rates advice and writes reports
    admin     also manages schedules, production-critical windows, weekly reports, the
              vulnerability data download and users

The account from DASHBOARD_USER / DASHBOARD_PASSWORD_HASH is always an admin (so an
existing install keeps working). More accounts live in a JSON file
(DASHBOARD_USERS_FILE) with password hashes only, managed from the console by an admin.
The server enforces every rule; the page only hides buttons a role cannot use.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import threading
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

ROLES = ("viewer", "engineer", "admin")
RANK = {r: i for i, r in enumerate(ROLES)}
NAME_RE = re.compile(r"^[A-Za-z0-9._@-]{2,64}$")
MIN_PASSWORD = 12

# POST endpoints a viewer may use (asking the AI changes nothing on the network or in the data).
VIEWER_POSTS = ("/api/ask", "/api/ai/warm")
# POST endpoints that need an admin. Everything else that changes something needs an engineer.
ADMIN_POSTS = ("/api/schedules", "/api/watch/windows", "/api/reports/settings", "/api/vulndb/update",
               "/api/users")
# GET endpoints with more than a viewer should take away.
ENGINEER_GETS = ("/api/ai/training-data", "/api/audit/log")


class UserError(ValueError):
    """Shown to the admin."""


def required_role(method: str, path: str) -> str:
    if method == "GET" or method == "HEAD":
        return "engineer" if path.startswith(ENGINEER_GETS) else "viewer"
    if path in VIEWER_POSTS:
        return "viewer"
    if path.startswith(ADMIN_POSTS):
        # "Run now" on a schedule is an ordinary scan an engineer could start by hand.
        if re.match(r"^/api/schedules/[^/]+/run$", path):
            return "engineer"
        return "admin"
    return "engineer"


def allowed(role: str | None, method: str, path: str) -> bool:
    return role in RANK and RANK[role] >= RANK[required_role(method, path)]


class UserStore:
    def __init__(self, path: str | None, *, admin_user: str = "", admin_hash: str = ""):
        self.path = Path(path) if path else None
        self.admin_user, self.admin_hash = admin_user, admin_hash
        self._lock = threading.Lock()

    def _load(self) -> list[dict]:
        if not self.path:
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        return [u for u in data if isinstance(u, dict) and u.get("name") and u.get("role") in ROLES] \
            if isinstance(data, list) else []

    def _save(self, users: list[dict]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(users, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def authenticate(self, name: str | None, password: str | None) -> str | None:
        """The user's role, or None."""
        if not name or password is None:
            return None
        if self.admin_user and hmac.compare_digest(name.encode(), self.admin_user.encode()):
            return "admin" if check_password_hash(self.admin_hash, password) else None
        for u in self._load():
            if hmac.compare_digest(name.encode(), str(u["name"]).encode()):
                return u["role"] if check_password_hash(u["password_hash"], password) else None
        check_password_hash(generate_password_hash("timing"), password)  # same cost for unknown names
        return None

    def list(self) -> list[dict]:
        out = [{"name": self.admin_user, "role": "admin", "built_in": True}] if self.admin_user else []
        out += [{"name": u["name"], "role": u["role"], "built_in": False, "created_by": u.get("created_by")}
                for u in self._load()]
        return out

    def save(self, name: str, role: str, password: str | None, by: str) -> dict:
        if not self.path:
            raise UserError("Extra users need DASHBOARD_USERS_FILE (run-console sets it).")
        name = str(name or "").strip()
        if not NAME_RE.match(name):
            raise UserError("User names: 2-64 letters, digits and . _ @ - only.")
        if role not in ROLES:
            raise UserError("Role must be viewer, engineer or admin.")
        if name == self.admin_user:
            raise UserError("That is the built-in admin account; change it with run-console -ResetPassword.")
        with self._lock:
            users = self._load()
            existing = next((u for u in users if u["name"] == name), None)
            if password:
                if len(password) < MIN_PASSWORD:
                    raise UserError(f"Passwords need at least {MIN_PASSWORD} characters.")
            elif existing is None:
                raise UserError("Give the new user a password.")
            if existing:
                existing["role"] = role
                if password:
                    existing["password_hash"] = generate_password_hash(password)
            else:
                users.append({"name": name, "role": role, "password_hash": generate_password_hash(password),
                              "created_by": by})
            self._save(users)
        return {"name": name, "role": role}

    def delete(self, name: str, by: str) -> None:
        if name == by:
            raise UserError("You cannot delete your own account.")
        if name == self.admin_user:
            raise UserError("The built-in admin account cannot be deleted.")
        with self._lock:
            users = self._load()
            if not any(u["name"] == name for u in users):
                raise UserError("No such user.")
            self._save([u for u in users if u["name"] != name])
