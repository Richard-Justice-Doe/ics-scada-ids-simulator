"""Console AI triage panel: /api/triage, console-side guardrails (monitor/triage.py)."""
import json
from pathlib import Path

import pytest

import triage as console_triage
from analyst import correlate as analyst_correlate
from analyst import guardrails as analyst_guardrails
from app import create_app

LABEL = "AI suggestion — verify before acting"


def _alert(ts, kind, sev, src="10.0.0.9", dst="10.0.0.10"):
    return {"timestamp": ts, "alert_type": kind, "severity": sev, "source_ip": src, "dest_ip": dst,
            "details": "d"}


def _record(inc_id, alerts, *, priority, status="ok", **triage):
    refs = [console_triage.alert_ref(a) for a in alerts]
    return {"kind": "incident_triage", "incident_id": inc_id, "status": status, "priority": priority,
            "generated": "2026-11-23T10:05:00Z", "model": "qwen2.5:7b-instruct",
            "incident": {"id": inc_id, "alert_refs": refs, "alert_count": len(alerts),
                         "rule_severity": "INFO", "alert_types": {}},
            "triage": ({"summary": "s", "likely_attack_chain": "c", "false_positive_likelihood": 0.9,
                        "confidence": 0.5, "attack_ids": ["T0846"], "recommended_steps": ["x"],
                        "cited_cves": [], **triage} if status == "ok" else None),
            "reason": "" if status == "ok" else "model unavailable: timed out"}


@pytest.fixture
def setup(tmp_path):
    alerts = [_alert("2026-11-23T10:00:00Z", "HONEYPOT_TOUCH", "CRITICAL"),
              _alert("2026-11-23T11:00:00Z", "RECON_SCAN", "MEDIUM", src="10.0.0.8"),
              _alert("2026-11-23T12:00:00Z", "FLOOD", "HIGH", src="10.0.0.7")]
    alerts_file = tmp_path / "alerts.jsonl"
    alerts_file.write_text("\n".join(json.dumps(a) for a in alerts) + "\n")
    enriched = tmp_path / "enriched.jsonl"

    def make(records, **kw):
        enriched.write_text("\n".join(json.dumps(r) for r in records) + "\nnot json\n")
        app = create_app([str(alerts_file)], allow_no_auth=True, analyst_file=str(enriched), **kw)
        return app.test_client()
    return alerts, make, enriched


def test_disabled_by_default(tmp_path):
    client = create_app([str(tmp_path / "none.jsonl")], allow_no_auth=True).test_client()
    assert client.get("/api/meta").get_json()["ai"]["enabled"] is False
    assert client.get("/api/triage").get_json()["enabled"] is False


def test_meta_carries_label(setup):
    _, make, _ = setup
    ai = make([]).get("/api/meta").get_json()["ai"]
    assert ai == {"enabled": True, "label": LABEL}


def test_critical_always_priority_one_even_if_file_says_otherwise(setup):
    alerts, make, _ = setup
    body = make([_record("INC-a", [alerts[0]], priority=5)]).get("/api/triage").get_json()
    inc = body["incidents"]["INC-a"]
    assert inc["priority"] == 1 and inc["critical"] is True and inc["ai_priority"] == 5
    assert body["refs"][console_triage.alert_ref(alerts[0])] == "INC-a"
    assert inc["label"] == LABEL


def test_ai_priority_never_below_rule_severity(setup):
    alerts, make, _ = setup
    body = make([_record("INC-b", [alerts[1]], priority=5), _record("INC-c", [alerts[2]], priority=4),
                 _record("INC-d", [alerts[2]], priority=1)]).get("/api/triage").get_json()
    assert body["incidents"]["INC-b"]["priority"] == 3   # MEDIUM floor
    assert body["incidents"]["INC-c"]["priority"] == 2   # HIGH floor
    assert body["incidents"]["INC-d"]["priority"] == 1   # AI may raise urgency


def test_bad_priority_values_fall_back_to_floor(setup):
    alerts, make, _ = setup
    body = make([_record("INC-e", [alerts[2]], priority="1"), _record("INC-f", [alerts[2]], priority=True),
                 _record("INC-g", [alerts[2]], priority=99)]).get("/api/triage").get_json()
    assert {body["incidents"][k]["priority"] for k in ("INC-e", "INC-f", "INC-g")} == {2}


def test_unavailable_record_shown_without_triage(setup):
    alerts, make, _ = setup
    inc = make([_record("INC-h", [alerts[0]], priority=1, status="ai_unavailable")]).get(
        "/api/triage").get_json()["incidents"]["INC-h"]
    assert inc["status"] == "ai_unavailable" and inc["triage"] is None and "timed out" in inc["reason"]


def test_latest_record_per_incident_wins(setup):
    alerts, make, _ = setup
    first = _record("INC-i", [alerts[2]], priority=2, summary="old")
    second = _record("INC-i", [alerts[2]], priority=2, summary="new")
    inc = make([first, second]).get("/api/triage").get_json()["incidents"]["INC-i"]
    assert inc["triage"]["summary"] == "new"


def test_alerts_api_unchanged_and_independent_of_analyst(setup):
    alerts, make, enriched = setup
    client = make([_record("INC-a", [alerts[0]], priority=5)])
    before = client.get("/api/alerts").get_json()["alerts"]
    enriched.unlink()  # analyst gone
    assert client.get("/api/alerts").get_json()["alerts"] == before
    body = client.get("/api/triage").get_json()
    assert body["available"] is False and body["incidents"] == {}
    assert {a["severity"] for a in before} == {"CRITICAL", "MEDIUM", "HIGH"}


def test_console_and_analyst_rules_stay_in_step():
    assert console_triage.CRITICAL_TYPES == analyst_correlate.CRITICAL_TYPES
    assert console_triage.SEVERITY_FLOOR == analyst_guardrails.SEVERITY_FLOOR
    sample = {"timestamp": "t", "alert_type": "K", "source_ip": None, "dest_ip": "d"}
    assert console_triage.alert_ref(sample) == analyst_correlate.alert_ref(sample) == "t|K||d"


def test_ui_labels_ai_output():
    js = (Path(__file__).resolve().parent.parent / "monitor" / "ui" / "app.js").read_text(encoding="utf-8")
    assert "AI suggestion — verify before acting" in js and "aiPanel" in js
    assert ".innerHTML" not in js and "insertAdjacentHTML" not in js
