"""Alert correlation into incidents (analyst/correlate.py)."""
import pytest

from analyst.correlate import alert_ref, correlate, incident_id, is_closed, parse_ts


def _alert(ts, src="10.0.0.9", dst="10.0.0.10", kind="UNAUTHORIZED_WRITE", sev="HIGH", **extra):
    return {"timestamp": ts, "alert_type": kind, "severity": sev, "source_ip": src, "dest_ip": dst,
            "details": "x", **extra}


def test_same_pair_within_window_is_one_incident():
    incidents = correlate([_alert("2026-11-23T10:00:00Z"), _alert("2026-11-23T10:00:20Z"),
                           _alert("2026-11-23T10:00:45Z")], window=30)
    assert len(incidents) == 1
    assert len(incidents[0].alerts) == 3


def test_gap_longer_than_window_starts_new_incident():
    incidents = correlate([_alert("2026-11-23T10:00:00Z"), _alert("2026-11-23T10:00:31Z")], window=30)
    assert len(incidents) == 2


def test_gap_exactly_window_stays_together():
    assert len(correlate([_alert("2026-11-23T10:00:00Z"), _alert("2026-11-23T10:00:30Z")], window=30)) == 1


def test_window_is_configurable():
    alerts = [_alert("2026-11-23T10:00:00Z"), _alert("2026-11-23T10:01:30Z")]
    assert len(correlate(alerts, window=30)) == 2
    assert len(correlate(alerts, window=120)) == 1
    with pytest.raises(ValueError):
        correlate(alerts, window=0)


def test_different_source_or_target_are_separate():
    incidents = correlate([
        _alert("2026-11-23T10:00:00Z"),
        _alert("2026-11-23T10:00:01Z", src="10.0.0.8"),
        _alert("2026-11-23T10:00:02Z", dst="10.0.0.40"),
    ])
    assert len(incidents) == 3


def test_unsorted_input_and_interleaved_pairs():
    incidents = correlate([
        _alert("2026-11-23T10:00:20Z"),
        _alert("2026-11-23T10:00:05Z", src="10.0.0.8"),
        _alert("2026-11-23T10:00:00Z"),
        _alert("2026-11-23T10:00:10Z", src="10.0.0.8"),
    ])
    assert [len(i.alerts) for i in incidents] == [2, 2]
    assert incidents[0].alerts[0]["timestamp"] == "2026-11-23T10:00:00Z"


def test_ids_are_deterministic_and_unique():
    alerts = [_alert("2026-11-23T10:00:00Z"), _alert("2026-11-23T11:00:00Z")]
    first, second = correlate(alerts), correlate(list(reversed(alerts)))
    assert [i.id for i in first] == [i.id for i in second]
    assert first[0].id != first[1].id
    assert first[0].id == incident_id("10.0.0.9", "10.0.0.10", parse_ts("2026-11-23T10:00:00Z"))
    assert first[0].id.startswith("INC-")


def test_incident_summary_fields():
    inc = correlate([
        _alert("2026-11-23T10:00:00Z", kind="RECON_DEVICE_ID", sev="MEDIUM",
               attack={"id": "T0888", "name": "Remote System Information Discovery"}),
        _alert("2026-11-23T10:00:05Z", kind="UNAUTHORIZED_WRITE", sev="HIGH", attack={"id": "T0855"}),
        _alert("2026-11-23T10:00:06Z", kind="UNAUTHORIZED_WRITE", sev="HIGH"),
    ])[0]
    s = inc.summary()
    assert s["alert_count"] == 3
    assert s["alert_types"] == {"RECON_DEVICE_ID": 1, "UNAUTHORIZED_WRITE": 2}
    assert s["rule_severity"] == "HIGH"
    assert s["critical"] is False
    assert s["attack_ids"] == ["T0855", "T0888"]
    assert s["start"] == "2026-11-23T10:00:00Z" and s["end"] == "2026-11-23T10:00:06Z"
    assert s["alert_refs"][0] == "2026-11-23T10:00:00Z|RECON_DEVICE_ID|10.0.0.9|10.0.0.10"


@pytest.mark.parametrize("kind", ["HONEYPOT_TOUCH", "DEVICE_RESTART", "FORCE_LISTEN_ONLY", "ENGINEERING_COMMAND"])
def test_critical_types_mark_incident_critical_even_if_logged_high(kind):
    inc = correlate([_alert("2026-11-23T10:00:00Z", kind=kind, sev="HIGH")])[0]
    assert inc.critical is True


def test_skips_status_messages_ml_alerts_and_bad_timestamps():
    incidents = correlate([
        _alert("2026-11-23T10:00:00Z", kind="BASELINE_LEARNED", sev="INFO", src="-", dst="-"),
        _alert("2026-11-23T10:00:00Z", kind="AI_ANOMALY", sev="MEDIUM", source="ml"),
        _alert("not a time"),
        _alert(None),
        "not a dict",
        _alert("2026-11-23T10:00:00Z"),
    ])
    assert len(incidents) == 1 and len(incidents[0].alerts) == 1


def test_is_closed():
    inc = correlate([_alert("2026-11-23T10:00:00Z")])[0]
    assert not is_closed(inc, inc.end + 10, 30)
    assert is_closed(inc, inc.end + 31, 30)


def test_alert_ref_matches_console_format():
    assert alert_ref(_alert("T", src="a", dst="b", kind="K")) == "T|K|a|b"
