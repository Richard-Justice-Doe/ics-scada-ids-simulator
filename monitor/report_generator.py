"""
Incident report generator for the ICS/SCADA lab detector.

Reads alerts.jsonl and writes a console summary plus a Markdown report.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ics_config import ALERT_LOG_PATH

DEFAULT_REPORT = "/var/log/ics/incident_report.md"


def load_alerts(path: str) -> list[dict]:
    alerts = []
    if not os.path.exists(path):
        return alerts
    with open(path, encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError as exc:
                print(f"Skipping malformed line {line_no}: {exc}", file=sys.stderr)
    return alerts


def render_markdown(alerts: list[dict], log_path: str) -> str:
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not alerts:
        return (
            "# ICS Lab Incident Summary\n\n"
            f"Generated: {generated}  \n"
            f"Source log: `{log_path}`\n\n"
            "No alerts recorded.\n"
        )

    times = sorted(a.get("timestamp", "") for a in alerts if a.get("timestamp")) or ["?"]
    types = Counter(a.get("alert_type", "UNKNOWN") for a in alerts)
    severities = Counter(a.get("severity", "UNKNOWN") for a in alerts)
    sources = sorted({a.get("source_ip", "?") for a in alerts})
    dests = sorted({a.get("dest_ip", "?") for a in alerts})
    assets = sorted({a.get("asset", "?") for a in alerts})

    lines = [
        "# ICS Lab Incident Summary",
        "",
        f"Generated: {generated}  ",
        f"Source log: `{log_path}`  ",
        "**Lab only — simulated substation, not a real incident.**",
        "",
        "## Overview",
        "",
        f"| Field | Value |",
        f"| --- | --- |",
        f"| Time range (UTC) | {times[0]} → {times[-1]} |",
        f"| Total alerts | {len(alerts)} |",
        f"| Alert types | {', '.join(f'{k} ({v})' for k, v in types.most_common())} |",
        f"| Severities | {', '.join(f'{k} ({v})' for k, v in severities.most_common())} |",
        f"| Source IPs | {', '.join(sources)} |",
        f"| Destination IPs | {', '.join(dests)} |",
        f"| Affected assets | {', '.join(assets)} |",
        "",
        "## Alert timeline",
        "",
        "| Timestamp | Type | Severity | Source | Dest | Details |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for alert in alerts:
        details = str(alert.get("details", "")).replace("|", "\\|")
        lines.append(
            f"| {alert.get('timestamp', '')} "
            f"| {alert.get('alert_type', '')} "
            f"| {alert.get('severity', '')} "
            f"| {alert.get('source_ip', '')} "
            f"| {alert.get('dest_ip', '')} "
            f"| {details} |"
        )
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    lines.append(
        "These events were generated inside the isolated Docker lab "
        "(`ics-lab` 172.28.0.0/24). They do not represent a compromise of "
        "real industrial equipment."
    )
    lines.append("")
    return "\n".join(lines)


def render_console(alerts: list[dict]) -> str:
    if not alerts:
        return "ICS Lab Incident Summary: no alerts recorded."
    types = Counter(a.get("alert_type", "UNKNOWN") for a in alerts)
    times = sorted(a.get("timestamp", "") for a in alerts if a.get("timestamp")) or ["?"]
    assets = sorted({a.get("asset", "?") for a in alerts})
    sources = sorted({a.get("source_ip", "?") for a in alerts})
    rows = [
        "============================================================",
        " ICS LAB INCIDENT SUMMARY",
        "============================================================",
        f" Time range     : {times[0]} → {times[-1]}",
        f" Total alerts   : {len(alerts)}",
        f" Alert types    : {dict(types)}",
        f" Affected assets: {', '.join(assets)}",
        f" Source IPs     : {', '.join(sources)}",
        "------------------------------------------------------------",
    ]
    for alert in alerts:
        rows.append(
            f" [{alert.get('severity', '')}] {alert.get('timestamp', '')}  "
            f"{alert.get('alert_type', '')}  "
            f"{alert.get('source_ip', '')} → {alert.get('dest_ip', '')}"
        )
        rows.append(f"          {alert.get('details', '')}")
    rows.append("============================================================")
    return "\n".join(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate an ICS lab incident report from detector alerts.")
    parser.add_argument("--log", default=ALERT_LOG_PATH, help="Path to alerts.jsonl")
    parser.add_argument("--output", default=DEFAULT_REPORT, help="Markdown report path")
    args = parser.parse_args()

    alerts = load_alerts(args.log)
    console = render_console(alerts)
    markdown = render_markdown(alerts, args.log)
    print(console)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(markdown, encoding="utf-8")
    print(f"\nMarkdown report written to {out}")


if __name__ == "__main__":
    main()
