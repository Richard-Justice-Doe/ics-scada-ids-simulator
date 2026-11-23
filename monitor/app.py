"""
Read-only alert dashboard for the ICS sensor.

Security:
  * HTTP Basic auth is required: DASHBOARD_USER + DASHBOARD_PASSWORD_HASH.
    Generate the hash with:  python app.py hash-password
  * The server refuses to start without credentials unless
    DASHBOARD_ALLOW_NO_AUTH=1 (only for the localhost-bound Docker lab).
  * Optional TLS: DASHBOARD_TLS_CERT + DASHBOARD_TLS_KEY. In production,
    putting a reverse proxy (nginx/Caddy) with TLS in front is preferred.
  * Strict security headers; the page loads no scripts.

Reads one or more alert JSONL files (DASHBOARD_ALERT_FILES, space/comma list).
"""
from __future__ import annotations

import getpass
import hmac
import json
import os
import sys
from collections import Counter

from flask import Flask, Response, render_template_string, request
from werkzeug.security import check_password_hash, generate_password_hash

TABLE_LIMIT = 200
API_LIMIT_MAX = 5000
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
DEFAULT_ALERT_FILE = "/var/log/ics/alerts.jsonl"

PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="refresh" content="10">
  <title>ICS IDS alerts</title>
  <style>
    :root { color-scheme: dark; }
    body { font-family: ui-monospace, Consolas, monospace; margin: 0; background: #0b1220; color: #d6e2f0; }
    header { background: #111b2e; border-bottom: 1px solid #243352; padding: 16px 24px; }
    h1 { margin: 0 0 6px; font-size: 18px; }
    .sub { color: #8aa0b8; font-size: 12px; }
    main { padding: 20px 24px 40px; }
    .stats { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 18px; }
    .card { background: #132033; border: 1px solid #243352; border-radius: 8px; padding: 12px 16px; min-width: 120px; }
    .card .n { font-size: 22px; }
    .types { color: #8aa0b8; font-size: 12px; margin-bottom: 14px; }
    .wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #243352; vertical-align: top; }
    th { color: #8aa0b8; }
    .sev-CRITICAL { color: #ff4d6d; font-weight: 700; }
    .sev-HIGH { color: #ff6b6b; font-weight: 700; }
    .sev-MEDIUM { color: #ffb020; font-weight: 700; }
    .sev-LOW, .sev-INFO { color: #7ee0a3; }
    .empty { color: #8aa0b8; padding: 24px 0; }
  </style>
</head>
<body>
  <header>
    <h1>ICS / SCADA intrusion detection</h1>
    <div class="sub">{{ total }} alerts from {{ files|length }} source(s) &nbsp;|&nbsp; showing newest {{ alerts|length }} &nbsp;|&nbsp; auto-refresh 10s</div>
  </header>
  <main>
    <div class="stats">
      <div class="card"><div>Total</div><div class="n">{{ total }}</div></div>
      {% for sev in severities %}
      <div class="card"><div>{{ sev }}</div><div class="n sev-{{ sev }}">{{ by_severity.get(sev, 0) }}</div></div>
      {% endfor %}
    </div>
    {% if by_type %}
    <div class="types">{% for t, n in by_type %}{{ t }}: {{ n }}{% if not loop.last %} &nbsp;·&nbsp; {% endif %}{% endfor %}</div>
    {% endif %}
    {% if alerts %}
    <div class="wrap"><table>
      <thead><tr><th>Time (UTC)</th><th>Sev</th><th>Type</th><th>ATT&amp;CK</th><th>Source</th><th>Target</th><th>Sensor</th><th>Details</th></tr></thead>
      <tbody>
      {% for a in alerts %}
        <tr>
          <td>{{ a.timestamp }}</td>
          <td class="sev-{{ a.severity }}">{{ a.severity }}</td>
          <td>{{ a.alert_type }}</td>
          <td>{% if a.attack %}{{ a.attack.id }} {{ a.attack.name }}{% endif %}</td>
          <td>{{ a.source_ip }}</td>
          <td>{{ a.dest_ip }}{% if a.asset and a.asset != a.dest_ip %} ({{ a.asset }}){% endif %}</td>
          <td>{{ a.sensor }}</td>
          <td>{{ a.details }}</td>
        </tr>
      {% endfor %}
      </tbody>
    </table></div>
    {% else %}
      <div class="empty">No alerts yet.</div>
    {% endif %}
  </main>
</body>
</html>
"""


def alert_files() -> list[str]:
    raw = os.environ.get("DASHBOARD_ALERT_FILES") or DEFAULT_ALERT_FILE
    return [p for p in raw.replace(",", " ").split() if p]


def read_alerts(paths: list[str]) -> list[dict]:
    """All alerts from every file, newest first."""
    alerts: list[dict] = []
    for path in paths:
        try:
            with open(path, encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(record, dict):
                        alerts.append(record)
        except FileNotFoundError:
            continue
    alerts.sort(key=lambda a: str(a.get("timestamp", "")), reverse=True)
    return alerts


def summarize(alerts: list[dict]) -> dict:
    return {
        "total": len(alerts),
        "by_severity": dict(Counter(a.get("severity", "UNKNOWN") for a in alerts)),
        "by_type": Counter(a.get("alert_type", "UNKNOWN") for a in alerts).most_common(),
    }


def create_app(
    paths: list[str] | None = None,
    *,
    user: str | None = None,
    password_hash: str | None = None,
    allow_no_auth: bool = False,
) -> Flask:
    if not allow_no_auth and not (user and password_hash):
        raise ValueError("dashboard credentials required (or allow_no_auth for the lab)")
    app = Flask(__name__)
    files = paths or alert_files()

    @app.before_request
    def require_auth():
        if allow_no_auth or request.path == "/healthz":
            return None
        auth = request.authorization
        if (
            auth is not None
            and auth.username is not None
            and auth.password is not None
            and hmac.compare_digest(auth.username.encode(), user.encode())
            and check_password_hash(password_hash, auth.password)
        ):
            return None
        return Response("Authentication required\n", 401,
                        {"WWW-Authenticate": 'Basic realm="ICS IDS", charset="UTF-8"'})

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'none'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/")
    def index():
        alerts = read_alerts(files)
        summary = summarize(alerts)
        return render_template_string(
            PAGE, alerts=alerts[:TABLE_LIMIT], files=files, severities=SEVERITIES, **summary,
        )

    @app.get("/api/alerts")
    def api_alerts():
        try:
            limit = max(1, min(int(request.args.get("limit", TABLE_LIMIT)), API_LIMIT_MAX))
        except ValueError:
            limit = TABLE_LIMIT
        alerts = read_alerts(files)
        body = {**summarize(alerts), "alerts": alerts[:limit]}
        return Response(json.dumps(body, default=str), mimetype="application/json")

    @app.get("/healthz")
    def healthz():
        return Response("ok\n", mimetype="text/plain")

    return app


def main(argv: list[str]) -> int:
    if argv[1:2] == ["hash-password"]:
        password = getpass.getpass("Dashboard password: ")
        if len(password) < 12:
            print("Use at least 12 characters.", file=sys.stderr)
            return 2
        if getpass.getpass("Repeat: ") != password:
            print("Passwords do not match.", file=sys.stderr)
            return 2
        print(generate_password_hash(password))
        return 0

    user = os.environ.get("DASHBOARD_USER", "")
    password_hash = os.environ.get("DASHBOARD_PASSWORD_HASH", "")
    allow_no_auth = os.environ.get("DASHBOARD_ALLOW_NO_AUTH") == "1"
    if not allow_no_auth and not (user and password_hash):
        print("Refusing to start: set DASHBOARD_USER and DASHBOARD_PASSWORD_HASH "
              "(python app.py hash-password).", file=sys.stderr)
        return 2
    if allow_no_auth:
        print("WARNING: dashboard authentication disabled (lab mode). Never use this on a real network.",
              file=sys.stderr)

    cert, key = os.environ.get("DASHBOARD_TLS_CERT"), os.environ.get("DASHBOARD_TLS_KEY")
    ssl_context = (cert, key) if cert and key else None
    if ssl_context is None and not allow_no_auth:
        print("WARNING: serving plain HTTP. Set DASHBOARD_TLS_CERT/KEY or put a TLS reverse proxy in front.",
              file=sys.stderr)

    app = create_app(user=user, password_hash=password_hash, allow_no_auth=allow_no_auth)
    app.run(
        host=os.environ.get("DASHBOARD_BIND", "0.0.0.0"),
        port=int(os.environ.get("DASHBOARD_PORT", "8080")),
        ssl_context=ssl_context,
        threaded=True,
        debug=False,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
