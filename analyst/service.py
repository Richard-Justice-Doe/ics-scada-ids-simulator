"""
The analyst service: poll the read-only inputs, correlate, triage, write.

  python -m analyst.service run     # loop forever (container default)
  python -m analyst.service once    # one pass, then exit

Output goes only to its own files: ANALYST_OUT_FILE (enriched.jsonl) and,
from the anomaly CLI, ANALYST_AI_ALERT_FILE. Inputs are never written.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time

from analyst.config import AnalystConfig
from analyst.correlate import correlate, is_closed
from analyst.guardrails import CveCache, priority_floor
from analyst.ollama_client import OllamaClient, OllamaUnavailable
from analyst.retrieve import Retriever
from analyst.store import Store
from analyst.triage import fallback, triage_incident

log = logging.getLogger("analyst.service")

MODEL_CHECK_SECONDS = 300.0


def read_jsonl(paths) -> list[dict]:
    out = []
    for path in paths:
        try:
            with open(path, encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(record, dict):
                        out.append(record)
        except (FileNotFoundError, PermissionError, IsADirectoryError):
            continue
    return out


class Analyst:
    def __init__(self, cfg: AnalystConfig, client: OllamaClient, store: Store, *, clock=time.time):
        self.cfg = cfg
        self.client = client
        self.store = store
        self.clock = clock
        self.cves = CveCache(cfg.cve_cache)
        self.retriever = Retriever(cfg, client, store, self.cves, clock=clock)
        self._model_checked = -1e18
        self._model_problem: str | None = None

    # -------------------------------------------------------------- output
    def write(self, record: dict) -> None:
        directory = os.path.dirname(self.cfg.out_file)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(self.cfg.out_file, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, default=str) + "\n")

    # --------------------------------------------------------------- model
    def model_problem(self) -> str | None:
        """None when the pinned model is installed and reachable, else the reason."""
        now = self.clock()
        if now - self._model_checked >= MODEL_CHECK_SECONDS or self._model_problem:
            self._model_checked = now
            try:
                self.client.verify_model(self.cfg.model, self.cfg.model_digest,
                                         allow_unpinned=self.cfg.allow_unpinned)
                self._model_problem = None
            except OllamaUnavailable as exc:
                self._model_problem = str(exc)
        return self._model_problem

    # ------------------------------------------------------------- context
    def context_for(self, incident) -> tuple[list[dict], list[dict]]:
        """(reference passages, past verdicts) for the prompt. Past verdicts: a later feature."""
        try:
            return self.retriever.for_incident(incident), []
        except Exception:  # noqa: BLE001 - context is optional; triage goes on without it
            log.exception("Retrieval failed for %s; triaging without reference passages", incident.id)
            return [], []

    # ----------------------------------------------------------- incidents
    def pending_incidents(self, now: float) -> list:
        window = self.cfg.correlation_window
        horizon = now - self.cfg.lookback_hours * 3600
        pending = []
        for incident in correlate(read_jsonl(self.cfg.alert_files), window):
            if incident.end < horizon or not is_closed(incident, now, window):
                continue
            done = self.store.get(f"incident:{incident.id}")
            if done and done["count"] == len(incident.alerts):
                if done["status"] == "ok" or now - done["ts"] < self.cfg.retry_unavailable_seconds:
                    continue
            pending.append(incident)
        pending.sort(key=lambda i: (priority_floor(i.rule_severity, i.alert_types), -i.end))
        return pending

    def triage_pending(self, now: float) -> int:
        pending = self.pending_incidents(now)[: self.cfg.max_per_cycle]
        if not pending:
            return 0
        problem = self.model_problem()
        known = self.cves.refresh().ids
        if not problem:
            try:
                self.retriever.refresh()
            except Exception:  # noqa: BLE001 - see context_for
                log.exception("Cannot refresh retrieval sources")
        for incident in pending:
            if problem:
                record = fallback(incident, self.cfg, problem)
            else:
                passages, examples = self.context_for(incident)
                record = triage_incident(incident, client=self.client, cfg=self.cfg, known_cves=known,
                                         passages=passages, examples=examples)
            self.write(record)
            self.store.set(f"incident:{incident.id}",
                           {"count": len(incident.alerts), "status": record["status"], "ts": now})
        return len(pending)

    def run_once(self) -> dict:
        now = self.clock()
        return {"incidents": self.triage_pending(now)}

    def run_forever(self) -> None:
        while True:
            try:
                stats = self.run_once()
                if any(stats.values()):
                    log.info("Cycle: %s", stats)
            except Exception:  # noqa: BLE001 - the analyst must keep running; it is advisory
                log.exception("Analyst cycle failed")
            time.sleep(self.cfg.poll_seconds)


def build(cfg: AnalystConfig) -> Analyst:
    client = OllamaClient(cfg.ollama_url, timeout=cfg.timeout, retries=cfg.retries)
    return Analyst(cfg, client, Store(os.path.join(cfg.data_dir, "analyst.db")))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="analyst.service", description="Offline AI analyst (advisory only).")
    parser.add_argument("command", nargs="?", default="run", choices=["run", "once"])
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    try:
        cfg = AnalystConfig.load()
    except (ValueError, OSError) as exc:
        log.error("Bad analyst configuration: %s", exc)
        return 2
    if not cfg.enabled:
        log.info("ANALYST_ENABLED=0: the analyst is off. Detection and the console are unaffected.")
        if args.command == "run":
            while True:  # stay up quietly so `restart: unless-stopped` does not loop
                time.sleep(3600)
        return 0
    analyst = build(cfg)
    log.info("Analyst started: model %s via %s, correlation window %.0f s",
             cfg.model, cfg.ollama_url, cfg.correlation_window)
    if args.command == "once":
        print(json.dumps(analyst.run_once()))
        return 0
    analyst.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
