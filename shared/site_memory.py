"""
Site memory store: operator notes and feedback on AI advice, kept on this machine.

Written by the console (logged-in users, CSRF-checked) and read by the analyst,
which gives them to the model with every network review (see analyst/memory.py).
Append-only JSONL; a deleted note is a tombstone line, so writers never rewrite
each other's data.
"""
from __future__ import annotations

import ipaddress
import json
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path

MAX_NOTE_CHARS = 500
MAX_STORED = 2000          # notes or feedback records; beyond this, ask the user to prune
VERDICTS = ("helpful", "wrong")
FIX_STATUSES = ("fixed", "accepted", "open")

_lock = threading.Lock()


class MemoryError_(ValueError):
    """A note or feedback the user should correct; the message is shown to them."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_jsonl(path: Path) -> list[dict]:
    out = []
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue  # partial line still being written, or junk
                if isinstance(record, dict):
                    out.append(record)
    except OSError:
        pass
    return out


def _append(path: Path, record: dict) -> None:
    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def _clean(text, limit: int) -> str:
    return " ".join(str(text or "").split())[:limit]


class SiteMemory:
    """Notes and feedback for one site."""

    def __init__(self, directory: str):
        self.dir = Path(directory)
        self.notes_path = self.dir / "notes.jsonl"
        self.feedback_path = self.dir / "feedback.jsonl"

    # ----------------------------------------------------------------- notes
    def notes(self) -> list[dict]:
        live: dict[str, dict] = {}
        for rec in _read_jsonl(self.notes_path):
            if rec.get("deleted"):
                live.pop(str(rec.get("id")), None)
            elif rec.get("id") and rec.get("text"):
                live[str(rec["id"])] = rec
        return sorted(live.values(), key=lambda r: r.get("created", ""), reverse=True)

    def add_note(self, text: str, author: str, ip: str = "") -> dict:
        raw = " ".join(str(text or "").split())
        if not raw:
            raise MemoryError_("Write the note first.")
        if len(raw) > MAX_NOTE_CHARS:
            raise MemoryError_(f"Keep notes under {MAX_NOTE_CHARS} characters.")
        if len(self.notes()) >= MAX_STORED:
            raise MemoryError_("Too many notes; delete old ones first.")
        ip = str(ip or "").strip()
        if ip:
            try:
                ip = str(ipaddress.ip_address(ip))
            except ValueError as exc:
                raise MemoryError_("That is not an IP address (leave it empty for a site-wide note).") from exc
        note = {"id": secrets.token_hex(6), "text": raw, "ip": ip, "author": _clean(author, 64), "created": _now()}
        _append(self.notes_path, note)
        return note

    def delete_note(self, note_id: str, author: str) -> None:
        note_id = str(note_id or "")
        if not any(n["id"] == note_id for n in self.notes()):
            raise MemoryError_("No such note.")
        _append(self.notes_path, {"id": note_id, "deleted": True, "author": _clean(author, 64), "created": _now()})

    # --------------------------------------------------------- conversations
    # Questions asked on the Ask AI tab, with the answer and the network data the model was given.
    # Rated answers become examples for later answers and the exportable training dataset.
    def conversations(self) -> list[dict]:
        return sorted(_read_jsonl(self.dir / "conversations.jsonl"), key=lambda r: r.get("created", ""),
                      reverse=True)

    def add_conversation(self, *, question: str, answer: str, model: str, author: str,
                         context: dict | None = None, unverified: list | None = None) -> dict:
        record = {"id": secrets.token_hex(6), "question": _clean(question, 1000), "answer": str(answer)[:8000],
                  "model": _clean(model, 80), "author": _clean(author, 64), "created": _now(),
                  "unverified": list(unverified or [])[:20], "context": context or {}}
        _append(self.dir / "conversations.jsonl", record)
        return record

    # ------------------------------------------------------ review requests
    # "Re-run the AI review" from the console; the analyst serves each request id once.
    def request_review(self, author: str) -> dict:
        record = {"id": secrets.token_hex(6), "author": _clean(author, 64), "created": _now()}
        _append(self.dir / "review_requests.jsonl", record)
        return record

    def review_requests(self) -> list[dict]:
        return _read_jsonl(self.dir / "review_requests.jsonl")

    # ----------------------------------------------------------- fix tracking
    # Engineers mark a scan finding "fixed" or "accepted risk" (or reopen it). Later scans check the
    # "fixed" claims (shared/fix_status.py); the analyst learns which fixes this site really carries out.
    def fix_marks(self) -> dict[str, dict]:
        """Latest mark per finding key ("host|port|title"). Reopened findings are left out."""
        latest: dict[str, dict] = {}
        for rec in _read_jsonl(self.dir / "fixes.jsonl"):
            if rec.get("key"):
                latest[str(rec["key"])] = rec
        return {k: v for k, v in latest.items() if v.get("status") in ("fixed", "accepted")}

    def mark_finding(self, *, host: str, port, title: str, status: str, note: str, author: str,
                     scan_id: str = "", severity: str = "") -> dict:
        if status not in FIX_STATUSES:
            raise MemoryError_("Status must be fixed, accepted or open.")
        try:
            host = str(ipaddress.ip_address(str(host or "").strip()))
        except ValueError as exc:
            raise MemoryError_("The finding has no valid device address.") from exc
        try:
            port = int(port) if port not in (None, "") else None
        except (TypeError, ValueError) as exc:
            raise MemoryError_("The finding's port is not a number.") from exc
        title = _clean(title, 400)
        if not title:
            raise MemoryError_("The finding has no title.")
        note = _clean(note, MAX_NOTE_CHARS)
        if status == "accepted" and not note:
            raise MemoryError_("Say why the risk is accepted (for example: isolated test bench, replaced in March).")
        if len(_read_jsonl(self.dir / "fixes.jsonl")) >= MAX_STORED * 5:
            raise MemoryError_("Fix tracking store is full.")
        record = {"id": secrets.token_hex(6), "key": f"{host}|{port}|{title}", "host": host, "port": port,
                  "title": title, "severity": _clean(severity, 10), "status": status, "note": note,
                  "scan_id": _clean(scan_id, 40), "author": _clean(author, 64), "created": _now()}
        _append(self.dir / "fixes.jsonl", record)
        return record

    # -------------------------------------------------------------- feedback
    def feedback(self) -> list[dict]:
        return sorted(_read_jsonl(self.feedback_path), key=lambda r: r.get("created", ""), reverse=True)

    def add_feedback(self, *, review_id: str, title: str, verdict: str, note: str, author: str) -> dict:
        if verdict not in VERDICTS:
            raise MemoryError_("Feedback must be 'helpful' or 'wrong'.")
        title = _clean(title, 200)
        if not review_id or not title:
            raise MemoryError_("Feedback needs the review and the item it is about.")
        if len(_read_jsonl(self.feedback_path)) >= MAX_STORED:
            raise MemoryError_("Feedback store is full.")
        record = {"id": secrets.token_hex(6), "review_id": _clean(review_id, 64), "title": title,
                  "verdict": verdict, "note": _clean(note, MAX_NOTE_CHARS),
                  "author": _clean(author, 64), "created": _now()}
        _append(self.feedback_path, record)
        return record
