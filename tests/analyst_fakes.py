"""Fake Ollama server for analyst tests: no model, no network."""
from __future__ import annotations

import hashlib
import json
import math
import re
import socket

from analyst.config import AnalystConfig

DIGEST = "a" * 64
EMBED_DIGEST = "b" * 64


def good_answer(**overrides) -> dict:
    answer = {
        "summary": "Unauthorized write from an unknown host.",
        "likely_attack_chain": "Discovery, then unauthorized command message.",
        "priority": 2,
        "false_positive_likelihood": 0.1,
        "attack_ids": ["T0855"],
        "recommended_steps": ["Identify the source host.", "Check PLC values with operations."],
        "cited_cves": [],
        "confidence": 0.7,
    }
    answer.update(overrides)
    return answer


def bag_of_words(text: str, dim: int = 64) -> list[float]:
    """Deterministic stand-in for an embedding model."""
    vec = [0.0] * dim
    for token in re.findall(r"[a-z0-9_]+", text.lower()):
        vec[int(hashlib.md5(token.encode()).hexdigest(), 16) % dim] += 1.0
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


class FakeOllama:
    """Callable transport for OllamaClient(transport=...)."""

    def __init__(self, answers=None, *, chat_error=None, embed_error=None, models=None):
        self.answers = list(answers or [good_answer()])
        self.chat_error = chat_error
        self.embed_error = embed_error
        self.models = models if models is not None else [
            {"name": "qwen2.5:7b-instruct", "digest": DIGEST},
            {"name": "nomic-embed-text:latest", "digest": EMBED_DIGEST},
        ]
        self.calls: list[tuple[str, dict | None]] = []

    @property
    def chats(self) -> list[dict]:
        return [p for u, p in self.calls if u.endswith("/api/chat")]

    def __call__(self, url: str, payload: dict | None, timeout: float) -> dict:
        self.calls.append((url, payload))
        if url.endswith("/api/tags"):
            return {"models": self.models}
        if url.endswith("/api/embed"):
            if self.embed_error:
                raise self.embed_error
            return {"embeddings": [bag_of_words(t) for t in payload["input"]]}
        if url.endswith("/api/chat"):
            if self.chat_error:
                raise self.chat_error
            answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
            if callable(answer):
                answer = answer(payload)
            content = answer if isinstance(answer, str) else json.dumps(answer)
            return {"message": {"role": "assistant", "content": content}, "done": True}
        raise AssertionError(f"unexpected URL {url}")


def timeout_error():
    return socket.timeout("timed out")


def make_cfg(tmp_path, **overrides) -> AnalystConfig:
    values = dict(
        enabled=True, model_digest=DIGEST, embed_digest=EMBED_DIGEST, ollama_url="http://ollama:11434",
        alert_files=[str(tmp_path / "alerts.jsonl")], scan_dir=str(tmp_path / "scans"),
        cve_cache=str(tmp_path / "cve_cache.json"), ir_doc=str(tmp_path / "IR.md"),
        feedback_file=str(tmp_path / "feedback.jsonl"), out_file=str(tmp_path / "out" / "enriched.jsonl"),
        ai_alert_file=str(tmp_path / "out" / "ai_alerts.jsonl"), data_dir=str(tmp_path / "data"),
        timeout=1.0, retries=1, lookback_hours=24 * 365 * 10,
    )
    values.update(overrides)
    return AnalystConfig(**values)


def alert(ts, kind="UNAUTHORIZED_WRITE", sev="HIGH", src="10.0.0.9", dst="10.0.0.10", **extra) -> dict:
    return {"timestamp": ts, "alert_type": kind, "severity": sev, "source_ip": src, "dest_ip": dst,
            "details": "Modbus write", **extra}


def write_jsonl(path, records) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        for r in records:
            handle.write(json.dumps(r) + "\n")


def read_jsonl(path) -> list[dict]:
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]
