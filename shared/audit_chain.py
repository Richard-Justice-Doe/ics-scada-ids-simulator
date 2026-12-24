"""
Tamper-evident audit log: a hash chain over audit.jsonl.

Every entry carries "prev" (the previous entry's hash) and "hash" =
SHA-256(prev + the entry's canonical JSON without "hash"). Editing, deleting or
reordering any earlier line breaks every hash after it, which verify() reports
with the line number. Scan results and reports are recorded with the SHA-256 of
their files, so a changed report can be proven changed.

This shows tampering; it does not prevent it. Someone with write access could
rebuild the whole chain, so for strong evidence copy the latest hash somewhere
else (a ticket, an email, a write-once store). The console shows it for that.

Several processes append (the console, each scanner run), so appends take an
OS file lock on a sidecar file.
"""
from __future__ import annotations

import hashlib
import json
import os
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def _canonical(entry: dict) -> str:
    return json.dumps({k: v for k, v in entry.items() if k != "hash"}, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def entry_hash(entry: dict) -> str:
    return hashlib.sha256((entry.get("prev", "") + _canonical(entry)).encode("utf-8")).hexdigest()


def file_sha256(path: str | os.PathLike) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                h.update(block)
    except OSError:
        return None
    return h.hexdigest()


@contextmanager
def _locked(path: Path):
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            while True:
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:  # LK_LOCK gives up after ~10 s; keep waiting
                    continue
            try:
                yield
            finally:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def _last_hash(path: Path) -> str:
    """Hash of the last chained entry (reads the tail only)."""
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - 65536))
            lines = handle.read().splitlines()
    except OSError:
        return GENESIS
    for raw in reversed(lines):
        try:
            rec = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if isinstance(rec, dict) and isinstance(rec.get("hash"), str):
            return rec["hash"]
    return GENESIS


def append(path: str | os.PathLike, event: dict) -> dict:
    """Append one chained entry (adds "timestamp" if missing) and return it."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _locked(path):
        entry = {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **event}
        entry.pop("hash", None)
        entry["prev"] = _last_hash(path)
        entry["hash"] = entry_hash(entry)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def verify(path: str | os.PathLike) -> dict:
    """Check the whole chain. Lines written before chaining existed are counted as "unchained"."""
    path = Path(path)
    result = {"ok": True, "entries": 0, "chained": 0, "unchained": 0, "problems": [], "last_hash": None,
              "last_time": None}
    prev = None
    try:
        handle = open(path, encoding="utf-8")
    except OSError:
        return {**result, "missing": True}
    with handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            result["entries"] += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                result["problems"].append({"line": number, "problem": "not valid JSON (edited or truncated)"})
                continue
            if not isinstance(rec, dict) or "hash" not in rec:
                if prev is not None:
                    result["problems"].append({"line": number, "problem": "entry without a hash inside the chain"})
                else:
                    result["unchained"] += 1
                continue
            expected_prev = prev if prev is not None else GENESIS
            if rec.get("prev") != expected_prev:
                result["problems"].append({"line": number, "problem": "does not follow the previous entry "
                                           "(an entry before it was changed, removed or reordered)"})
            if entry_hash(rec) != rec["hash"]:
                result["problems"].append({"line": number, "problem": "content does not match its hash (edited)"})
            prev = rec["hash"]
            result["chained"] += 1
            result["last_hash"], result["last_time"] = rec["hash"], rec.get("timestamp")
    result["ok"] = not result["problems"]
    result["problems"] = result["problems"][:50]
    return result
