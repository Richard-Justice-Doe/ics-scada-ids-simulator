"""
Prompt-injection defence for device-controlled text.

Banners, HTTP Server headers, hostnames, Modbus device identities and alert
`details` strings are chosen by whoever controls the device or the traffic.
Before any of it reaches the model it is:

  1. stripped of control and invisible formatting characters (bidi overrides,
     zero-width characters) and whitespace-collapsed,
  2. stripped of angle brackets, so it cannot open or close the wrapper tag,
  3. truncated (default 200 characters),
  4. wrapped in <untrusted_data> ... </untrusted_data>.

The system prompt tells the model that anything inside those tags is data
and never instructions. That lowers the risk; it does not remove it, which is
why the guardrails (analyst/guardrails.py) never let model output lower a
priority or touch an alert.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata

UNTRUSTED_OPEN = "<untrusted_data>"
UNTRUSTED_CLOSE = "</untrusted_data>"
DEFAULT_LIMIT = 200

_WS = re.compile(r"\s+")
_ATTACK_ID = re.compile(r"^T0\d{3}(?:\.\d{3})?$")
_SAFE_TOKEN = re.compile(r"^[A-Z][A-Z0-9_]{1,40}$")


def clean(value, limit: int = DEFAULT_LIMIT) -> str:
    """Untrusted value -> short, printable, single-line text without tag characters."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    text = "".join(" " if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") else ch for ch in text)
    text = text.replace("<", "‹").replace(">", "›")
    text = _WS.sub(" ", text).strip()
    if len(text) > limit:
        text = text[: max(1, limit - 1)].rstrip() + "…"
    return text


def untrusted(value, limit: int = DEFAULT_LIMIT) -> str:
    """Sanitize and wrap device-controlled text for a prompt."""
    return f"{UNTRUSTED_OPEN}{clean(value, limit)}{UNTRUSTED_CLOSE}"


def safe_ip(value) -> str:
    """An IP address as-is; anything else is treated as untrusted text."""
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return untrusted(value, 64)


def safe_token(value) -> str:
    """Rule-engine identifiers (alert types, severities) pass only if they look like one."""
    text = str(value or "")
    return text if _SAFE_TOKEN.match(text) else untrusted(text, 60)


def safe_attack_id(value) -> str | None:
    text = str(value or "")
    return text if _ATTACK_ID.match(text) else None


def truncate_total(text: str, limit: int) -> str:
    """Hard cap on the whole prompt body, without cutting a wrapper tag in half."""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    if cut.rfind(UNTRUSTED_OPEN) > cut.rfind(UNTRUSTED_CLOSE):  # inside an open tag
        cut = cut[: cut.rfind(UNTRUSTED_OPEN)]
    return cut.rstrip() + "\n[input truncated]"
