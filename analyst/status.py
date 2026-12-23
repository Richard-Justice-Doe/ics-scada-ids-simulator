"""
What the analyst is doing right now, for the console's live AI status.

The analyst may run in another container, so it writes a small status.json next to
its output (atomic replace) and the console reads it. Stale files (analyst stopped)
are reported as such by the reader.
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

STALE_SECONDS = 120  # the analyst rewrites its status at least every pass (10 s)


def write_status(directory: str | None, state: str, detail: str = "", **extra) -> None:
    if not directory:
        return
    path = Path(directory)
    try:
        path.mkdir(parents=True, exist_ok=True)
        record = {"state": state, "detail": detail[:300], "epoch": time.time(),
                  "updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **extra}
        tmp = path / "status.json.tmp"
        tmp.write_text(json.dumps(record), encoding="utf-8")
        os.replace(tmp, path / "status.json")
    except OSError:
        pass  # status is best effort; never stop the analyst for it


def read_status(directory: str | None, now: float | None = None) -> dict:
    if not directory:
        return {"state": "off", "detail": "No AI analyst is configured."}
    try:
        record = json.loads((Path(directory) / "status.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"state": "unknown", "detail": "The AI analyst has not reported yet."}
    if not isinstance(record, dict):
        return {"state": "unknown", "detail": ""}
    age = (now or time.time()) - float(record.get("epoch") or 0)
    busy = record.get("state") in ("reviewing", "summarizing")  # one model call can take minutes
    if age > (STALE_SECONDS * 15 if busy else STALE_SECONDS):
        return {**record, "state": "stopped", "detail": "The AI analyst has stopped reporting."}
    return record
