"""
Minimal Ollama HTTP client (stdlib only).

* Talks only to OLLAMA_URL. Proxy environment variables are ignored, so a
  stray HTTP_PROXY can never route prompts off the ai-internal network.
* Every request has a timeout and a bounded number of retries; failures
  raise OllamaUnavailable and the caller writes a fallback record.
* verify_model() checks the installed model's digest against the pin.
"""
from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request

log = logging.getLogger("analyst.ollama")


class OllamaUnavailable(RuntimeError):
    pass


def _normalize_name(name: str) -> str:
    return name if ":" in name else f"{name}:latest"


def _normalize_digest(digest: str) -> str:
    return str(digest or "").lower().removeprefix("sha256:")


def _urllib_transport(url: str, payload: dict | None, timeout: float) -> dict:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET",
                                 headers={"Content-Type": "application/json"})
    with opener.open(req, timeout=timeout) as resp:
        return json.load(resp)


class OllamaClient:
    def __init__(self, base_url: str, *, timeout: float = 120.0, retries: int = 2,
                 transport=None, sleep=time.sleep):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"OLLAMA_URL must be an http(s) URL, got {base_url!r}")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.retries = max(0, int(retries))
        self._transport = transport or _urllib_transport
        self._sleep = sleep

    def _call(self, path: str, payload: dict | None = None, timeout: float | None = None) -> dict:
        url = f"{self.base_url}{path}"
        last = None
        for attempt in range(self.retries + 1):
            try:
                result = self._transport(url, payload, timeout or self.timeout)
                if not isinstance(result, dict):
                    raise ValueError("unexpected response")
                return result
            except urllib.error.HTTPError as exc:
                last = f"HTTP {exc.code}"
                if exc.code == 404:  # model not installed: retrying will not help
                    break
            except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
                last = str(getattr(exc, "reason", exc)) or exc.__class__.__name__
            if attempt < self.retries:
                self._sleep(min(10.0, 1.0 * 2 ** attempt))
        raise OllamaUnavailable(f"{path}: {last}")

    def chat(self, messages: list[dict], *, model: str, temperature: float = 0.1) -> str:
        """Non-streaming chat in JSON mode. Returns the assistant text."""
        payload = {
            "model": model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {"temperature": temperature},
        }
        result = self._call("/api/chat", payload)
        content = (result.get("message") or {}).get("content")
        if not isinstance(content, str):
            raise OllamaUnavailable("/api/chat: no message content")
        return content

    def embed(self, texts: list[str], *, model: str) -> list[list[float]]:
        result = self._call("/api/embed", {"model": model, "input": texts})
        vectors = result.get("embeddings")
        if not isinstance(vectors, list) or len(vectors) != len(texts):
            raise OllamaUnavailable("/api/embed: unexpected response")
        return vectors

    def installed(self) -> dict[str, str]:
        """{model name: digest} for every installed model."""
        result = self._call("/api/tags", None, timeout=min(self.timeout, 15.0))
        return {_normalize_name(m.get("name", "")): _normalize_digest(m.get("digest", ""))
                for m in result.get("models", []) if isinstance(m, dict)}

    def verify_model(self, name: str, digest: str, *, allow_unpinned: bool = False) -> str:
        """The installed digest; raise OllamaUnavailable unless `name` is installed with the pinned digest."""
        models = self.installed()
        have = models.get(_normalize_name(name))
        if have is None:
            raise OllamaUnavailable(f"model {name} is not installed (run the ai-setup profile)")
        want = _normalize_digest(digest)
        if not want:
            if allow_unpinned:
                log.warning("Model %s is not pinned (installed digest %s). Set its digest pin.", name, have)
                return have
            raise OllamaUnavailable(f"model {name} has no pinned digest; set ANALYST_MODEL_DIGEST={have}")
        if have != want:
            raise OllamaUnavailable(f"model {name} digest mismatch: installed {have[:12]}, pinned {want[:12]}")
        return have
