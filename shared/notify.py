"""
Alert notification: webhook (Slack / Microsoft Teams / generic JSON) and syslog.

Built to sit on the detection hot path without slowing it down:

* the severity threshold and per-key dedupe window are decided synchronously
  (cheap dictionary lookups), so a port scan does not page someone 500 times;
* the actual network send runs on a single background worker with a bounded
  queue, so a slow or unreachable webhook can never stall packet capture.

Standard library only.
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import queue
import threading
import time
import urllib.request
from dataclasses import dataclass
from typing import Callable

log = logging.getLogger("ics.notify")

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
WEBHOOK_FORMATS = ("slack", "teams", "generic")

_SYSLOG_LEVEL = {
    "INFO": logging.INFO,
    "LOW": logging.INFO,
    "MEDIUM": logging.WARNING,
    "HIGH": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}

_DEDUPE_TABLE_LIMIT = 10_000
_QUEUE_LIMIT = 1_000


@dataclass
class NotifyConfig:
    min_severity: str = "HIGH"
    dedupe_seconds: float = 300.0
    webhook_url: str = ""
    webhook_format: str = "slack"  # slack | teams | generic
    syslog_host: str = ""
    syslog_port: int = 514


def format_text(record: dict) -> str:
    attack = record.get("attack") or {}
    technique = f" [{attack['id']} {attack.get('name', '')}]" if attack.get("id") else ""
    return (
        f"[{record.get('severity')}] {record.get('alert_type')}{technique} "
        f"{record.get('source_ip')} -> {record.get('dest_ip')} "
        f"(sensor {record.get('sensor', '?')}): {record.get('details')}"
    )


def build_payload(record: dict, fmt: str) -> dict:
    if fmt == "generic":
        return record
    if fmt == "teams":
        # Format accepted by the Teams "post to a channel when a webhook
        # request is received" workflow (Adaptive Card envelope).
        return {
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [{"type": "TextBlock", "text": format_text(record), "wrap": True}],
                },
            }],
        }
    return {"text": format_text(record)}  # Slack incoming webhook


def _http_post(url: str, payload: dict, timeout: float = 5.0) -> None:
    data = json.dumps(payload, default=str).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST", headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - scheme checked
        resp.read(1)


class Notifier:
    """Severity-filtered, de-duplicated alert fan-out."""

    def __init__(
        self,
        cfg: NotifyConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
        transport: Callable[[str, dict], None] | None = None,
        start_worker: bool = True,
    ):
        if cfg.webhook_url and not cfg.webhook_url.startswith(("https://", "http://")):
            raise ValueError("webhook_url must be an http(s) URL")
        if cfg.webhook_format not in WEBHOOK_FORMATS:
            raise ValueError(f"webhook_format must be one of {WEBHOOK_FORMATS}")
        if cfg.min_severity.upper() not in SEVERITY_RANK:
            raise ValueError(f"min_severity must be one of {list(SEVERITY_RANK)}")
        if cfg.webhook_url.startswith("http://"):
            log.warning("Webhook uses plain HTTP; alert contents will cross the network unencrypted")

        self.cfg = cfg
        self._clock = clock
        self._transport = transport or _http_post
        self._min_rank = SEVERITY_RANK[cfg.min_severity.upper()]
        self._last_sent: dict[tuple, float] = {}
        self._lock = threading.Lock()
        self._queue: queue.Queue[dict] = queue.Queue(maxsize=_QUEUE_LIMIT)
        self._worker: threading.Thread | None = None
        self._syslog: logging.Logger | None = None

        if cfg.syslog_host:
            handler = logging.handlers.SysLogHandler(address=(cfg.syslog_host, cfg.syslog_port))
            self._syslog = logging.getLogger("ics.syslog")
            self._syslog.propagate = False
            self._syslog.setLevel(logging.INFO)
            self._syslog.addHandler(handler)

        if start_worker and cfg.webhook_url:
            self._worker = threading.Thread(target=self._run, name="ics-notify", daemon=True)
            self._worker.start()

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.webhook_url or self._syslog)

    def should_send(self, record: dict) -> bool:
        if SEVERITY_RANK.get(str(record.get("severity", "")).upper(), 0) < self._min_rank:
            return False
        key = (record.get("alert_type"), record.get("source_ip"), record.get("dest_ip"))
        now = self._clock()
        with self._lock:
            last = self._last_sent.get(key)
            if last is not None and now - last < self.cfg.dedupe_seconds:
                return False
            self._last_sent[key] = now
            if len(self._last_sent) > _DEDUPE_TABLE_LIMIT:
                cutoff = now - self.cfg.dedupe_seconds
                self._last_sent = {k: t for k, t in self._last_sent.items() if t >= cutoff}
        return True

    def send(self, record: dict) -> bool:
        """Fan an alert out. Returns True if it passed the filters."""
        if not self.enabled or not self.should_send(record):
            return False
        if self._syslog is not None:
            level = _SYSLOG_LEVEL.get(str(record.get("severity")).upper(), logging.WARNING)
            self._syslog.log(level, "ics-ids: %s", json.dumps(record, default=str))
        if self.cfg.webhook_url:
            payload = build_payload(record, self.cfg.webhook_format)
            if self._worker is None:
                self._deliver(payload)
            else:
                try:
                    self._queue.put_nowait(payload)
                except queue.Full:
                    log.warning("Notification queue full; dropping webhook for %s", record.get("alert_type"))
        return True

    def _deliver(self, payload: dict) -> None:
        try:
            self._transport(self.cfg.webhook_url, payload)
        except Exception as exc:  # noqa: BLE001 - never let alerting crash detection
            log.warning("Webhook delivery failed: %s", exc)

    def _run(self) -> None:
        while True:
            self._deliver(self._queue.get())
