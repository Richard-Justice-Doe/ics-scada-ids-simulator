"""
Analyst settings. Environment variables override the optional [analyst]
table in the site TOML file (ICS_SITE_CONFIG).

  ANALYST_ENABLED              1 = run triage (lab default), 0 = off (sensor default)
  ANALYST_MODEL                chat model name            (qwen2.5:7b-instruct)
  ANALYST_MODEL_DIGEST         sha256 digest the model must have (the pin)
  ANALYST_EMBED_MODEL          embedding model name       (nomic-embed-text)
  ANALYST_EMBED_DIGEST         sha256 digest of the embedding model
  ANALYST_ALLOW_UNPINNED       1 = accept a model when no digest is configured (lab only)
  OLLAMA_URL                   http://ollama:11434 (reachable only on ai-internal)
  ANALYST_CORRELATION_WINDOW   seconds between alerts of one incident (30)
  ANALYST_MAX_INPUT_CHARS      cap on the text sent to the model per request (6000)
  ANALYST_FIELD_MAX_CHARS      cap per device-controlled field (200)
  ANALYST_TIMEOUT / ANALYST_RETRIES   per-request timeout (s) and retries
"""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields

DEFAULT_MODEL = "qwen2.5:7b-instruct"
DEFAULT_EMBED_MODEL = "nomic-embed-text"


def _bool(value) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _list(value) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    return [p for p in str(value).replace(",", " ").split() if p]


@dataclass(frozen=True)
class AnalystConfig:
    enabled: bool = False
    model: str = DEFAULT_MODEL
    model_digest: str = ""
    embed_model: str = DEFAULT_EMBED_MODEL
    embed_digest: str = ""
    allow_unpinned: bool = False
    ollama_url: str = "http://ollama:11434"
    correlation_window: float = 30.0
    max_input_chars: int = 6000
    field_max_chars: int = 200
    timeout: float = 120.0
    retries: int = 2
    temperature: float = 0.1
    # inputs (read-only mounts)
    alert_files: list[str] = field(default_factory=lambda: [
        "/data/monitor/alerts.jsonl", "/data/canary/alerts.jsonl"])
    scan_dir: str = "/data/console/scans"
    cve_cache: str = "/data/console/cve_cache.json"
    ir_doc: str = "/data/docs/INCIDENT_RESPONSE.md"
    feedback_file: str = "/data/console/feedback/feedback.jsonl"
    # outputs (the analyst's own)
    out_file: str = "/var/log/ics-analyst/enriched.jsonl"
    ai_alert_file: str = "/var/log/ics-analyst/ai_alerts.jsonl"
    data_dir: str = "/var/lib/ics-analyst"
    # loop
    poll_seconds: float = 15.0
    lookback_hours: float = 24.0
    max_per_cycle: int = 5
    retry_unavailable_seconds: float = 600.0
    top_k: int = 4
    few_shot: int = 3

    @classmethod
    def load(cls, env=None, site_path: str | None = None) -> "AnalystConfig":
        env = os.environ if env is None else env
        values: dict = {}
        site_path = site_path or env.get("ICS_SITE_CONFIG")
        if site_path and os.path.exists(site_path):
            with open(site_path, "rb") as handle:
                values.update(tomllib.load(handle).get("analyst", {}))
        env_map = {
            "ANALYST_ENABLED": "enabled", "ANALYST_MODEL": "model", "ANALYST_MODEL_DIGEST": "model_digest",
            "ANALYST_EMBED_MODEL": "embed_model", "ANALYST_EMBED_DIGEST": "embed_digest",
            "ANALYST_ALLOW_UNPINNED": "allow_unpinned", "OLLAMA_URL": "ollama_url",
            "ANALYST_CORRELATION_WINDOW": "correlation_window", "ANALYST_MAX_INPUT_CHARS": "max_input_chars",
            "ANALYST_FIELD_MAX_CHARS": "field_max_chars", "ANALYST_TIMEOUT": "timeout",
            "ANALYST_RETRIES": "retries", "ANALYST_ALERT_FILES": "alert_files", "ANALYST_SCAN_DIR": "scan_dir",
            "ANALYST_CVE_CACHE": "cve_cache", "ANALYST_IR_DOC": "ir_doc",
            "ANALYST_FEEDBACK_FILE": "feedback_file", "ANALYST_OUT_FILE": "out_file",
            "ANALYST_AI_ALERT_FILE": "ai_alert_file", "ANALYST_DATA_DIR": "data_dir",
            "ANALYST_POLL_SECONDS": "poll_seconds", "ANALYST_LOOKBACK_HOURS": "lookback_hours",
            "ANALYST_MAX_PER_CYCLE": "max_per_cycle", "ANALYST_TOP_K": "top_k",
        }
        for var, key in env_map.items():
            if env.get(var, "") != "":
                values[key] = env[var]
        known = {f.name: f for f in fields(cls)}
        converted = {}
        for key, value in values.items():
            if key not in known:
                continue
            default = known[key].default
            if key == "alert_files":
                converted[key] = _list(value)
            elif isinstance(default, bool):
                converted[key] = _bool(value)
            elif isinstance(default, int):
                converted[key] = int(value)
            elif isinstance(default, float):
                converted[key] = float(value)
            else:
                converted[key] = str(value)
        cfg = cls(**converted)
        if cfg.correlation_window <= 0 or cfg.max_input_chars < 500 or cfg.field_max_chars < 20:
            raise ValueError("ANALYST_CORRELATION_WINDOW must be > 0, ANALYST_MAX_INPUT_CHARS >= 500, "
                             "ANALYST_FIELD_MAX_CHARS >= 20")
        return cfg
