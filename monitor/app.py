"""
Optional live-alert dashboard for the ICS/SCADA lab detector.

Reads /var/log/ics/alerts.jsonl and auto-refreshes every few seconds.
Bind address is the PLC network namespace (monitor sidecar TAP).
"""
from __future__ import annotations

import json
import os

from flask import Flask, Response, render_template_string

from ics_config import ALERT_LOG_PATH, DASHBOARD_PORT, HMI_IP, PLC_IP

app = Flask(__name__)

PAGE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="refresh" content="5">
  <title>ICS Lab IDS — live alerts</title>
  <style>
    :root { color-scheme: dark; }
    body { font-family: ui-monospace, Consolas, monospace; margin: 0; background: #0b1220; color: #d6e2f0; }
    header { background: #111b2e; border-bottom: 1px solid #243352; padding: 16px 24px; }
    h1 { margin: 0 0 6px; font-size: 18px; letter-spacing: 0.04em; }
    .sub { color: #8aa0b8; font-size: 12px; }
    .banner { background: #3a2208; color: #ffd7a8; padding: 8px 24px; font-size: 12px; }
    main { padding: 20px 24px 40px; }
    .stats { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 18px; }
    .card { background: #132033; border: 1px solid #243352; border-radius: 8px; padding: 12px 16px; min-width: 140px; }
    .card .n { font-size: 22px; color: #7ee0a3; }
    .card.warn .n { color: #ffb020; }
    .card.high .n { color: #ff6b6b; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #243352; vertical-align: top; }
    th { color: #8aa0b8; font-weight: 600; }
    .sev-HIGH { color: #ff6b6b; font-weight: 700; }
    .sev-MEDIUM { color: #ffb020; font-weight: 700; }
    .empty { color: #8aa0b8; padding: 24px 0; }
  </style>
</head>
<body>
  <header>
    <h1>ICS / SCADA lab — intrusion detection</h1>
    <div class="sub">Simulated 13.8 kV bus &nbsp;|&nbsp; PLC {{ plc }} &nbsp;|&nbsp; authorized HMI {{ hmi }} &nbsp;|&nbsp; auto-refresh 5s</div>
  </header>
  <div class="banner">Educational lab dashboard. These alerts come from a Docker simulation, not real critical infrastructure.</div>
  <main>
    <div class="stats">
      <div class="card"><div>Total alerts</div><div class="n">{{ total }}</div></div>
      <div class="card high"><div>Unauthorized writes</div><div class="n">{{ writes }}</div></div>
      <div class="card warn"><div>Out of range</div><div class="n">{{ ranges }}</div></div>
      <div class="card high"><div>Flood</div><div class="n">{{ floods }}</div></div>
    </div>
    {% if alerts %}
    <table>
      <thead>
        <tr><th>Time (UTC)</th><th>Type</th><th>Sev</th><th>Source</th><th>Dest</th><th>Details</th></tr>
      </thead>
      <tbody>
        {% for a in alerts %}
        <tr>
          <td>{{ a.timestamp }}</td>
          <td>{{ a.alert_type }}</td>
          <td class="sev-{{ a.severity }}">{{ a.severity }}</td>
          <td>{{ a.source_ip }}</td>
          <td>{{ a.dest_ip }}</td>
          <td>{{ a.details }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
    {% else %}
      <div class="empty">No alerts yet. Normal HMI polling should stay quiet.</div>
    {% endif %}
  </main>
</body>
</html>
"""


def read_alerts() -> list[dict]:
    if not os.path.exists(ALERT_LOG_PATH):
        return []
    alerts = []
    with open(ALERT_LOG_PATH, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    alerts.reverse()
    return alerts[:200]


@app.get("/")
def index():
    alerts = read_alerts()
    counts = {"UNAUTHORIZED_WRITE": 0, "OUT_OF_RANGE": 0, "FLOOD": 0}
    for alert in alerts:
        kind = alert.get("alert_type")
        if kind in counts:
            counts[kind] += 1
    return render_template_string(
        PAGE,
        alerts=alerts,
        total=len(alerts),
        writes=counts["UNAUTHORIZED_WRITE"],
        ranges=counts["OUT_OF_RANGE"],
        floods=counts["FLOOD"],
        plc=PLC_IP,
        hmi=HMI_IP,
    )


@app.get("/api/alerts")
def api_alerts():
    return Response(
        json.dumps(read_alerts()),
        mimetype="application/json",
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=DASHBOARD_PORT, debug=False)
