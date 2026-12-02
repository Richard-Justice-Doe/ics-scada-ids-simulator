"""
Reference passages for the triage prompt (retrieval).

Sources, all read-only and none of them written by devices on the network:

  * the site's incident-response playbook (ANALYST_IR_DOC), one passage per
    `##` section and one per row of its alert-type table;
  * the ATT&CK for ICS techniques the detection rules use (shared/alerts.py);
  * the local CVE cache (NVD description, CVSS, CISA KEV), limited to CVEs
    that the console's scans found on some host. Scan finding *text* is not
    used: it quotes device banners. Only the host IP and the CVE id are.

Selection for one incident:

  1. Pinned, no model needed: the playbook rows for the incident's alert
     types, the playbook's "First 15 minutes" section when the rule floor is
     priority 1 or 2, the incident's ATT&CK techniques, and the CVEs scans
     found on the incident's target (KEV first, then CVSS; at most 3).
  2. Similarity search fills up to ANALYST_TOP_K passages, using the embedding
     model only when it is installed with its pinned digest. The query is
     built only from validated fields (alert types, ATT&CK ids, severity),
     never from device-controlled text, so a banner cannot steer retrieval.
     Vectors are cached in the analyst's SQLite store, keyed by model,
     installed digest and text.

Retrieval is advisory context. If the playbook is missing, the scans are
empty or the embedding model is down, the analyst triages with what it has.
"""
from __future__ import annotations

import glob
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import time

from analyst.correlate import Incident
from analyst.guardrails import CveCache, priority_floor
from analyst.ollama_client import OllamaUnavailable
from analyst.sanitize import safe_attack_id

try:  # the container copies shared/; tests put it on sys.path
    from alerts import TECHNIQUES
except ImportError:  # the container: PYTHONPATH=/app, shared/ is under it
    from shared.alerts import TECHNIQUES

log = logging.getLogger("analyst.retrieve")

EMBED_CHECK_SECONDS = 300.0
EMBED_BATCH = 32
MAX_CVES_PER_TARGET = 3
PLAYBOOK = "incident response playbook"

_ALERT_TYPE = re.compile(r"^[A-Z][A-Z0-9_]{1,40}$")
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_CONFIDENCE = re.compile(r"^[a-z_]{1,20}$")
_BACKTICK_TYPE = re.compile(r"`([A-Z][A-Z0-9_]{1,40})`")


def _slug(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:48] or "section"


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def _is_separator(cells: list[str]) -> bool:
    return all(set(c) <= set("-: ") for c in cells)


def _split_table(title: str, slug: str, lines: list[str], rows: dict[str, list[dict]]) -> list[str]:
    """Move rows naming alert types into `rows`; return the table lines that stay in the section."""
    header = _cells(lines[0])
    kept: list[str] = []
    extracted = False
    for line in lines[1:]:
        cells = _cells(line)
        types = _BACKTICK_TYPE.findall(cells[0])
        if _is_separator(cells) or not types:
            kept.append(line)
            continue
        extracted = True
        fields = "; ".join(f"{h}: {c}" for h, c in zip(header, cells) if h and c)
        passage = {"id": f"ir:{slug}:{_slug(cells[0])}", "source": PLAYBOOK,
                   "text": f"{title}. {fields}".replace("`", "")}
        for alert_type in types:
            rows.setdefault(alert_type, []).append(passage)
    if not extracted:
        return lines
    rest = [line for line in kept if not _is_separator(_cells(line))]
    return [lines[0], *kept] if rest else []


def parse_playbook(text: str) -> tuple[list[dict], dict[str, list[dict]]]:
    """Markdown playbook -> (section passages, {alert type: [row passages]}).

    A table row whose first cell names alert types in backticks becomes its own
    passage; the rest of the section (prose, other tables) is one passage.
    """
    sections: list[dict] = []
    rows: dict[str, list[dict]] = {}
    for block in re.split(r"(?m)^## ", text)[1:]:
        title, _, body = block.partition("\n")
        title = title.strip()
        slug = _slug(title)
        prose: list[str] = []
        table: list[str] = []
        for line in body.splitlines() + [""]:
            if line.lstrip().startswith("|"):
                table.append(line)
                continue
            if table:
                prose += _split_table(title, slug, table, rows)
                table = []
            prose.append(line)
        lines = [line for line in prose if line.strip()]
        if lines:
            sections.append({"id": f"ir:{slug}", "source": PLAYBOOK,
                             "text": f"{title}\n" + "\n".join(lines).replace("`", "")})
    return sections, rows


def scan_cves(scan_dir: str) -> dict[str, dict[str, str]]:
    """{host ip: {CVE id: match confidence}} from every scan's findings.jsonl."""
    out: dict[str, dict[str, str]] = {}
    for path in sorted(glob.glob(os.path.join(scan_dir, "*", "findings.jsonl"))):
        try:
            with open(path, encoding="utf-8") as handle:
                lines = handle.readlines()
        except (OSError, UnicodeDecodeError):
            continue
        for line in lines:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict) or not isinstance(record.get("evidence"), dict):
                continue
            evidence = record["evidence"]
            cve = evidence.get("cve")
            if not isinstance(cve, str) or not _CVE_ID.match(cve):
                continue
            try:
                host = str(ipaddress.ip_address(str(record.get("host"))))
            except ValueError:
                continue
            confidence = evidence.get("confidence")
            confidence = confidence if isinstance(confidence, str) and _CONFIDENCE.match(confidence) else ""
            known = out.setdefault(host, {})
            if cve not in known or known[cve] == "product":  # keep the stronger match
                known[cve] = confidence or known.get(cve, "")
    return out


def cve_passage(record: dict, kev: set[str], *, host: str | None = None, confidence: str = "") -> dict:
    meta = []
    if isinstance(record.get("cvss"), (int, float)) and not isinstance(record.get("cvss"), bool):
        meta.append(f"CVSS {record['cvss']}")
    if isinstance(record.get("severity"), str) and _ALERT_TYPE.match(record["severity"]):
        meta.append(record["severity"])
    if record["id"] in kev:
        meta.append("in CISA KEV: known to be exploited")
    head = record["id"] + (f" ({', '.join(meta)})" if meta else "")
    if host:
        found = "possibly affects" if confidence == "product" else "affects"
        head += f". A scan found it {found} the incident target {host}"
    description = record.get("description") if isinstance(record.get("description"), str) else ""
    return {"id": f"cve:{record['id']}", "source": "local CVE cache (NVD)", "text": f"{head}. {description}"}


def attack_passage(ids: list[str]) -> dict | None:
    known = [i for i in ids if safe_attack_id(i) and i in TECHNIQUES]
    if not known:
        return None
    text = "MITRE ATT&CK for ICS techniques in this incident: " + "; ".join(f"{i} {TECHNIQUES[i]}" for i in known)
    return {"id": "attack:" + ",".join(known), "source": "MITRE ATT&CK for ICS", "text": text}


def query_text(incident: Incident) -> str:
    """The similarity-search query, from validated fields only."""
    s = incident.summary()
    types = [t for t in sorted(s["alert_types"]) if _ALERT_TYPE.match(str(t))]
    techniques = [f"{i} {TECHNIQUES.get(i, '')}".strip() for i in s["attack_ids"] if safe_attack_id(i)]
    severity = s["rule_severity"] if _ALERT_TYPE.match(str(s["rule_severity"])) else "unknown"
    return (f"ICS/OT security incident. Rule severity {severity}. Alert types: {', '.join(types) or 'none'}. "
            f"ATT&CK for ICS: {'; '.join(techniques) or 'none'}.")


def cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    norm = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return dot / norm if norm else 0.0


class Retriever:
    def __init__(self, cfg, client, store, cves: CveCache, *, clock=time.time):
        self.cfg = cfg
        self.client = client
        self.store = store
        self.cves = cves
        self.clock = clock
        self.sections: list[dict] = []
        self.rows: dict[str, list[dict]] = {}
        self.host_cves: dict[str, dict[str, str]] = {}
        self._playbook_mtime: float | None = None
        self._embed_checked = -1e18
        self._embed_digest: str | None = None  # installed digest when usable, else None
        self._embed_problem: str | None = None

    # ------------------------------------------------------------- sources
    def refresh(self) -> "Retriever":
        """Reload the playbook if it changed and re-read the scan results."""
        try:
            mtime = os.path.getmtime(self.cfg.ir_doc)
        except OSError:
            mtime = None
        if mtime != self._playbook_mtime:
            self.sections, self.rows = [], {}
            if mtime is not None:
                try:
                    with open(self.cfg.ir_doc, encoding="utf-8") as handle:
                        self.sections, self.rows = parse_playbook(handle.read())
                except (OSError, UnicodeDecodeError) as exc:
                    log.warning("Cannot read playbook %s: %s", self.cfg.ir_doc, exc)
            self._playbook_mtime = mtime
        self.host_cves = scan_cves(self.cfg.scan_dir)
        return self

    # ---------------------------------------------------------- embeddings
    def embeddings_ready(self) -> bool:
        now = self.clock()
        if now - self._embed_checked >= EMBED_CHECK_SECONDS:
            self._embed_checked = now
            try:
                self._embed_digest = self.client.verify_model(
                    self.cfg.embed_model, self.cfg.embed_digest, allow_unpinned=self.cfg.allow_unpinned) or ""
                self._embed_problem = None
            except OllamaUnavailable as exc:
                self._embed_digest = None
                if str(exc) != self._embed_problem:  # log each new reason once, not every check
                    log.warning("Similarity search off, using pinned passages only: %s", exc)
                self._embed_problem = str(exc)
        return self._embed_digest is not None

    def _document(self, text: str) -> str:
        return f"search_document: {text}" if self.cfg.embed_model.startswith("nomic-embed") else text

    def _query(self, text: str) -> str:
        return f"search_query: {text}" if self.cfg.embed_model.startswith("nomic-embed") else text

    def vectors(self, texts: list[str]) -> list[list[float]]:
        """Embed texts, reusing cached vectors. Raises OllamaUnavailable."""
        prefix = f"{self.cfg.embed_model}\0{self._embed_digest or ''}\0"
        keys = [hashlib.sha256((prefix + t).encode()).hexdigest() for t in texts]
        cached = self.store.get_vectors(keys)
        missing = list(dict.fromkeys(k for k in keys if k not in cached))
        by_key = dict(zip(keys, texts))
        for start in range(0, len(missing), EMBED_BATCH):
            batch = missing[start:start + EMBED_BATCH]
            fresh = self.client.embed([by_key[k] for k in batch], model=self.cfg.embed_model)
            new = dict(zip(batch, fresh))
            self.store.put_vectors(new)
            cached.update(new)
        return [cached[k] for k in keys]

    # ----------------------------------------------------------- selection
    def pool(self) -> list[dict]:
        """Every passage similarity search may pick from."""
        passages = list(self.sections)
        seen = {p["id"] for p in passages}
        for row_list in self.rows.values():
            for p in row_list:
                if p["id"] not in seen:
                    seen.add(p["id"])
                    passages.append(p)
        # ATT&CK names alone carry little meaning: they are pinned for the incident's own ids only.
        found = sorted({c for cves in self.host_cves.values() for c in cves if c in self.cves.records})
        passages += [cve_passage(self.cves.records[c], self.cves.kev) for c in found]
        return passages

    def pinned(self, incident: Incident) -> list[dict]:
        s = incident.summary()
        out: list[dict] = []
        for alert_type in sorted(s["alert_types"]):
            out += self.rows.get(alert_type, [])
        if priority_floor(s["rule_severity"], s["alert_types"]) <= 2:
            out += [p for p in self.sections if p["id"].startswith("ir:first-")][:1]
        attack = attack_passage(s["attack_ids"])
        if attack:
            out.append(attack)
        try:
            target = str(ipaddress.ip_address(str(s["dest_ip"])))
        except ValueError:
            target = None
        on_target = self.host_cves.get(target, {}) if target else {}
        ranked = sorted((c for c in on_target if c in self.cves.records),
                        key=lambda c: (c not in self.cves.kev, -(self.cves.records[c].get("cvss") or 0), c))
        out += [cve_passage(self.cves.records[c], self.cves.kev, host=target, confidence=on_target[c])
                for c in ranked[:MAX_CVES_PER_TARGET]]
        unique, seen = [], set()
        for p in out:
            if p["id"] not in seen:
                seen.add(p["id"])
                unique.append(p)
        return unique

    def search(self, incident: Incident, k: int, exclude: set[str]) -> list[dict]:
        candidates = [p for p in self.pool() if p["id"] not in exclude]
        if k <= 0 or not candidates:
            return []
        vecs = self.vectors([self._query(query_text(incident))] + [self._document(p["text"]) for p in candidates])
        scored = sorted(zip((cosine(vecs[0], v) for v in vecs[1:]), range(len(candidates))), reverse=True)
        return [candidates[i] for _, i in scored[:k]]

    def for_incident(self, incident: Incident) -> list[dict]:
        pinned = self.pinned(incident)
        room = self.cfg.top_k - len(pinned)
        if room <= 0 or not self.embeddings_ready():
            return pinned
        try:
            return pinned + self.search(incident, room, {p["id"] for p in pinned})
        except OllamaUnavailable as exc:
            log.warning("Similarity search failed for %s, using pinned passages only: %s", incident.id, exc)
            return pinned
