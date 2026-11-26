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


def write_json(obj, path: str) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(obj, indent=1, default=str), encoding="utf-8")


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


def _devices_markdown(devices: list[dict]) -> list[str]:
    lines = [
        "## Devices found",
        "",
        "| Device | Type | Maker | Open ports (software) | Problems |",
        "| --- | --- | --- | --- | --- |",
    ]
    for d in devices:
        name = " / ".join(dict.fromkeys(x for x in (d.get("display_name"), d.get("name"), d.get("hostname"),
                                                     d.get("netbios_name")) if x))
        label = f"{d['ip']}" + (f" ({name})" if name else "") + (f"<br>{d['mac']}" if d.get("mac") else "")
        services = ", ".join(
            f"{s['port']} {s.get('product') or s.get('service') or ''}{(' ' + s['version']) if s.get('version') else ''}".strip()
            for s in d.get("services", [])) or "none open"
        problems = ", ".join(f"{n} {sev.lower()}" for sev, n in sorted(
            d.get("problems", {}).items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 99))) or "none"
        cells = [label, d.get("type") or "", d.get("vendor") or "", services, problems]
        lines.append("| " + " | ".join(str(c).replace("|", "\\|") for c in cells) + " |")
    lines.append("")
    return lines


def render_markdown(findings: list[Finding], scope: str, meta: dict | None = None,
                    devices: list[dict] | None = None) -> str:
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
    if devices is not None:
        lines += _devices_markdown(devices)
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
