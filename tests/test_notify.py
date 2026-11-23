"""Notification filtering, dedupe and payload formats (shared/notify.py)."""
import pytest

from notify import NotifyConfig, Notifier


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def record(severity="HIGH", kind="UNAUTHORIZED_WRITE", src="10.0.0.9"):
    return {"severity": severity, "alert_type": kind, "source_ip": src, "dest_ip": "10.0.0.10",
            "details": "test", "attack": {"id": "T0855", "name": "Unauthorized Command Message"}}


def make(fmt="slack", **cfg):
    sent, clock = [], Clock()
    notifier = Notifier(
        NotifyConfig(webhook_url="https://hooks.example.invalid/x", webhook_format=fmt,
                     dedupe_seconds=60, **cfg),
        clock=clock, transport=lambda url, payload: sent.append(payload), start_worker=False,
    )
    return notifier, sent, clock


def test_below_threshold_not_sent():
    notifier, sent, _ = make()
    assert notifier.send(record("MEDIUM")) is False
    assert sent == []


def test_dedupe_window():
    notifier, sent, clock = make()
    assert notifier.send(record())
    assert not notifier.send(record())           # duplicate within 60 s
    assert notifier.send(record(src="10.0.0.8"))  # different source -> new key
    clock.now = 61
    assert notifier.send(record())
    assert len(sent) == 3


def test_slack_payload_contains_technique():
    notifier, sent, _ = make()
    notifier.send(record("CRITICAL"))
    assert "T0855" in sent[0]["text"] and "[CRITICAL]" in sent[0]["text"]


def test_teams_adaptive_card():
    notifier, sent, _ = make("teams")
    notifier.send(record())
    card = sent[0]["attachments"][0]
    assert card["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert "UNAUTHORIZED_WRITE" in card["content"]["body"][0]["text"]


def test_generic_sends_full_record():
    notifier, sent, _ = make("generic")
    notifier.send(record())
    assert sent[0]["alert_type"] == "UNAUTHORIZED_WRITE"


def test_transport_failure_does_not_raise():
    def boom(url, payload):
        raise OSError("network down")
    notifier = Notifier(NotifyConfig(webhook_url="https://x.invalid/"), transport=boom, start_worker=False)
    assert notifier.send(record()) is True


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://x/y"])
def test_rejects_non_http_webhook(url):
    with pytest.raises(ValueError):
        Notifier(NotifyConfig(webhook_url=url), start_worker=False)


def test_disabled_notifier_sends_nothing():
    notifier = Notifier(NotifyConfig(), start_worker=False)
    assert notifier.enabled is False
    assert notifier.send(record("CRITICAL")) is False
