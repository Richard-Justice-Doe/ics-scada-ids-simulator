"""
JSON schemas for model output, and a strict validator (no extra dependency).

The model must return exactly these fields; anything else is dropped, and
any missing or mistyped field makes the whole answer invalid (fallback).
"""
from __future__ import annotations

import json
import re

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
ATTACK_RE = re.compile(r"^T0\d{3}(?:\.\d{3})?$")

INCIDENT_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string", "maxLength": 1200},
        "likely_attack_chain": {"type": "string", "maxLength": 1200},
        "priority": {"type": "integer", "minimum": 1, "maximum": 5},
        "false_positive_likelihood": {"type": "number", "minimum": 0, "maximum": 1},
        "attack_ids": {"type": "array", "items": {"type": "string", "pattern": ATTACK_RE.pattern}, "maxItems": 10},
        "recommended_steps": {"type": "array", "items": {"type": "string", "maxLength": 400}, "maxItems": 10},
        "cited_cves": {"type": "array", "items": {"type": "string", "pattern": CVE_RE.pattern}, "maxItems": 20},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    },
    "required": ["summary", "likely_attack_chain", "priority", "false_positive_likelihood",
                 "attack_ids", "recommended_steps", "cited_cves", "confidence"],
}

SCAN_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string", "maxLength": 1200},
        "fix_first": {
            "type": "array", "maxItems": 10,
            "items": {"type": "object",
                      "properties": {"ref": {"type": "string", "maxLength": 8},
                                     "reason": {"type": "string", "maxLength": 400}},
                      "required": ["ref", "reason"]},
        },
        "cited_cves": {"type": "array", "items": {"type": "string", "pattern": CVE_RE.pattern}, "maxItems": 20},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    },
    "required": ["summary", "fix_first", "cited_cves", "confidence"],
}


class SchemaError(ValueError):
    pass


def _check(value, spec: dict, path: str):
    kind = spec["type"]
    if kind == "string":
        if not isinstance(value, str):
            raise SchemaError(f"{path}: expected string")
        if len(value) > spec.get("maxLength", 10_000):
            raise SchemaError(f"{path}: too long")
        if "pattern" in spec and not re.match(spec["pattern"], value):
            raise SchemaError(f"{path}: bad format")
        return value.strip()
    if kind in ("integer", "number"):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise SchemaError(f"{path}: expected {kind}")
        if kind == "integer" and int(value) != value:
            raise SchemaError(f"{path}: expected integer")
        if not spec.get("minimum", float("-inf")) <= value <= spec.get("maximum", float("inf")):
            raise SchemaError(f"{path}: out of range")
        return int(value) if kind == "integer" else float(value)
    if kind == "array":
        if not isinstance(value, list):
            raise SchemaError(f"{path}: expected array")
        if len(value) > spec.get("maxItems", 1000):
            raise SchemaError(f"{path}: too many items")
        return [_check(v, spec["items"], f"{path}[{i}]") for i, v in enumerate(value)]
    if kind == "object":
        if not isinstance(value, dict):
            raise SchemaError(f"{path or 'answer'}: expected object")
        missing = [k for k in spec["required"] if k not in value]
        if missing:
            raise SchemaError(f"missing {', '.join(missing)}")
        return {k: _check(value[k], spec["properties"][k], f"{path}.{k}".lstrip("."))
                for k in spec["properties"] if k in value}
    raise SchemaError(f"unsupported schema type {kind}")


def validate(answer, schema: dict) -> dict:
    """Model text or parsed JSON -> validated dict (extra keys dropped). Raises SchemaError."""
    if isinstance(answer, (str, bytes)):
        try:
            answer = json.loads(answer)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise SchemaError(f"not JSON: {exc}") from None
    return _check(answer, schema, "")
