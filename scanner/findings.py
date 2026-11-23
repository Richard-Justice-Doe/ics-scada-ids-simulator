"""
Finding model and report rendering for the ICS assessment scanner.

A Finding is one observation about one asset: a reachable service, an
unauthenticated protocol, a weak configuration, a version with known CVEs.
Findings are serialized to JSONL and rendered to console + Markdown so the
output matches the detector/report_generator style already used in this lab.
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Finding:
    host: str
    port: int
    title: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    category: str  # exposure | auth | config | version | discovery
    detail: str
    recommendation: str = ""
    evidence: dict = field(default_factory=dict)
    timestamp: str = field(default_factory=utc_now)

    def sort_key(self) -> tuple:
        return (SEVERITY_ORDER.get(self.severity, 99), self.host, self.port)


def write_jsonl(findings: list[Finding], path: str) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as handle:
        for f in findings:
            handle.write(json.dumps(asdict(f)) + "\n")


def render_console(findings: list[Finding], scope: str, meta: dict | None = None) -> str:
    rows = [
        "============================================================",
        " ICS ASSESSMENT — FINDINGS",
        "============================================================",
        f" Generated : {utc_now()}",
        f" Scope     : {scope}",
        *[f" {k.capitalize():<10}: {v}" for k, v in (meta or {}).items()],
        f" Findings  : {len(findings)}",
    ]
    if findings:
        sev = Counter(f.severity for f in findings)
        rows.append(f" By severity: {dict(sev)}")
    rows.append("------------------------------------------------------------")
    if not findings:
        rows.append(" No findings. (No in-scope ICS services responded.)")
    for f in sorted(findings, key=Finding.sort_key):
        rows.append(f" [{f.severity}] {f.host}:{f.port}  {f.title}")
        rows.append(f"          {f.detail}")
        if f.recommendation:
            rows.append(f"          fix: {f.recommendation}")
    rows.append("============================================================")
    return "\n".join(rows)


def render_markdown(findings: list[Finding], scope: str, meta: dict | None = None) -> str:
    lines = [
        "# ICS Assessment Report",
        "",
        f"Generated: {utc_now()}  ",
        f"Authorized scope: `{scope}`  ",
        *[f"{k.capitalize()}: {v}  " for k, v in (meta or {}).items()],
        f"Total findings: {len(findings)}",
        "",
        "> Authorized assessment output. Run only against networks you own or "
        "are explicitly authorized to test.",
        "",
    ]
    if findings:
        sev = Counter(f.severity for f in findings)
        lines += [
            "## Summary",
            "",
            "| Severity | Count |",
            "| --- | --- |",
            *[f"| {k} | {v} |" for k, v in sorted(sev.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 99))],
            "",
            "## Findings",
            "",
            "| Severity | Host | Port | Title | Detail | Recommendation |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for f in sorted(findings, key=Finding.sort_key):
            detail = f.detail.replace("|", "\\|")
            rec = f.recommendation.replace("|", "\\|")
            lines.append(
                f"| {f.severity} | {f.host} | {f.port} | {f.title} | {detail} | {rec} |"
            )
    else:
        lines.append("No in-scope ICS services responded.")
    lines.append("")
    return "\n".join(lines)
