"""
Analyst service: correlate alerts into incidents and summarize each one once.

    python -m analyst.run                       # keep running (container default)
    python -m analyst.run --once --alerts logs/monitor/alerts.jsonl --out incidents.jsonl

An incident is summarized when it is closed (no new alert for the correlation
window), so the summary covers the whole incident. With --once every incident
is summarized immediately. Incidents already in the output file are skipped,
so restarts never repeat work or call the model twice for the same incident.

Settings (flags override environment):
  ANALYST_ALERT_FILES   alert logs, space/comma separated
  ANALYST_OUTPUT        incidents.jsonl to append to
  ANALYST_WINDOW        correlation window in seconds (default 30)
  OLLAMA_URL            e.g. http://host.docker.internal:11434
  OLLAMA_MODEL          model name; empty = rule-based summaries only
  OLLAMA_TIMEOUT        seconds per model call (default 180)
  ANALYST_SCANS_DIR     console scan results; each finished scan gets an AI network review
  ANALYST_REVIEWS       reviews.jsonl to append to
  ANALYST_INVENTORY     site.toml / inventory.toml with [[assets]] (names, unknown devices)
  BASELINE_PATH         the sensor's baseline.json (devices seen passively)
  ANALYST_MEMORY_DIR    site memory (operator notes, feedback); default: next to the reviews
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time

from analyst.correlate import correlate, is_closed
from analyst.memory import SiteMemory, compare_scans, previous_scan, site_knowledge
from analyst.review import review_scan
from analyst.status import write_status
from analyst.summarize import DEFAULT_OLLAMA_URL, DEFAULT_TIMEOUT, OllamaClient, enrich

try:  # the analyst image and the tests put shared/ on sys.path
    from device_inventory import build_devices, finished_scans, load_assets, load_baseline
except ImportError:  # pragma: no cover - repo-root imports
    from shared.device_inventory import build_devices, finished_scans, load_assets, load_baseline

log = logging.getLogger("ics.analyst")

DEFAULT_ALERTS = "/var/log/ics/alerts.jsonl /var/log/ics-canary/alerts.jsonl"
DEFAULT_OUTPUT = "/var/lib/ics-analyst/incidents.jsonl"


def _split(raw: str) -> list[str]:
    return [p for p in raw.replace(",", " ").split() if p]


def read_jsonl(paths: list[str]) -> list[dict]:
    records = []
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
                        continue  # partial line still being written, or junk
                    if isinstance(record, dict):
                        records.append(record)
        except (FileNotFoundError, PermissionError):
            continue
    return records


def done_ids(path: str) -> set[str]:
    return {str(r["id"]) for r in read_jsonl([path]) if r.get("id")}


def process(alert_files: list[str], output: str, client: OllamaClient | None, *,
            window: float, now: float | None, done: set[str], status_dir: str | None = None) -> int:
    """Summarize every closed, not-yet-summarized incident. `now=None` treats all as closed."""
    written = 0
    for incident in correlate(read_jsonl(alert_files), window=window):
        if incident.id in done or (now is not None and not is_closed(incident, now, window)):
            continue
        log.info("Summarizing %s (%s -> %s, %d alerts)", incident.id, incident.source_ip,
                 incident.dest_ip, len(incident.alerts))
        write_status(status_dir, "summarizing", f"Summarizing incident {incident.source_ip} -> {incident.dest_ip}")
        started = time.monotonic()
        record = enrich(incident, client)
        analysis = record["analysis"]
        if analysis.get("ai_error"):
            log.warning("%s: AI summary unavailable (%s); used rule-based summary", incident.id, analysis["ai_error"])
        else:
            log.info("%s: summary by %s in %.1fs", incident.id, analysis.get("model") or analysis["by"],
                     time.monotonic() - started)
        _append(output, record)
        done.add(incident.id)
        written += 1
    return written


def _append(path: str, record: dict) -> None:
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def review_next_scan(scans_dir: str, reviews_out: str, client: OllamaClient | None, *, alert_files: list[str],
                     baseline_path: str | None, inventory_path: str | None, reviewed: set[str],
                     memory_dir: str | None = None, status_dir: str | None = None) -> str | None:
    """Review the newest finished scan that has no review yet, or re-review the newest scan when
    someone asked for it from the console. Returns the scan id, or None.

    The review is given what the site already knows (notes, feedback, changes since the
    previous scan of the same devices) and stores the fixed/new/still-open comparison.
    """
    scans = finished_scans(scans_dir)
    todo = next((s for s in scans if s["meta"].get("id") and s["meta"]["id"] not in reviewed), None)
    request = None
    if todo is None and memory_dir and scans:
        served = {r.get("request_id") for r in read_jsonl([reviews_out]) if r.get("request_id")}
        request = next((q for q in SiteMemory(memory_dir).review_requests()
                        if q.get("id") and q["id"] not in served), None)
        if request is not None:
            todo = scans[0]
            log.info("Re-review requested by %s", request.get("author"))
    if todo is None:
        return None
    scan_id = todo["meta"]["id"]
    devices = build_devices(baseline=load_baseline(baseline_path), alerts=read_jsonl(alert_files),
                            scans=scans, assets=load_assets(inventory_path))
    log.info("Reviewing scan %s (%s): %d devices, %d findings", scan_id, todo["meta"].get("scope"),
             len(devices), len(todo["findings"]))
    progress = compare_scans(todo, previous_scan(scans, todo))
    known = site_knowledge(SiteMemory(memory_dir) if memory_dir else None, progress, devices, scans)
    if progress:
        log.info("Scan %s vs %s: %d fixed, %d new, %d still open", scan_id, progress["compared_with"],
                 progress["fixed_count"], progress["new_count"], progress["still_open"])
    write_status(status_dir, "reviewing", f"Reviewing {todo['meta'].get('scope')}: {len(devices)} devices, "
                 f"{len(todo['findings'])} findings")
    started = time.monotonic()
    record = review_scan(todo, devices, client, site_knowledge=known, progress=progress)
    if request is not None:
        record.update({"request_id": request["id"], "requested_by": request.get("author")})
    if record.get("ai_error"):
        log.warning("Scan %s: AI review unavailable (%s); used rule-based review", scan_id, record["ai_error"])
    else:
        log.info("Scan %s: review by %s in %.1fs (%d priorities; %d ungrounded or repeated dropped)", scan_id,
                 record.get("model") or record["by"], time.monotonic() - started, len(record["priorities"]),
                 record.get("dropped_priorities", 0))
    _append(reviews_out, record)
    reviewed.add(scan_id)
    return scan_id


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    env = os.environ.get
    p = argparse.ArgumentParser(description="Correlate ICS alerts into incidents and summarize them.")
    p.add_argument("--alerts", nargs="+", default=_split(env("ANALYST_ALERT_FILES", DEFAULT_ALERTS)))
    p.add_argument("--out", default=env("ANALYST_OUTPUT", DEFAULT_OUTPUT))
    p.add_argument("--window", type=float, default=float(env("ANALYST_WINDOW", "30")))
    p.add_argument("--interval", type=float, default=10.0, help="Seconds between checks for new incidents.")
    p.add_argument("--once", action="store_true", help="Summarize everything now and exit.")
    p.add_argument("--ollama-url", default=env("OLLAMA_URL", DEFAULT_OLLAMA_URL))
    p.add_argument("--model", default=env("OLLAMA_MODEL", ""), help="Ollama model; empty = rules only.")
    p.add_argument("--timeout", type=float, default=float(env("OLLAMA_TIMEOUT", str(DEFAULT_TIMEOUT))))
    p.add_argument("--scans-dir", default=env("ANALYST_SCANS_DIR", ""),
                   help="Console scan results to review; empty = no network reviews.")
    p.add_argument("--reviews-out", default=env("ANALYST_REVIEWS", "/var/lib/ics-analyst/reviews.jsonl"))
    p.add_argument("--inventory", default=env("ANALYST_INVENTORY", ""))
    p.add_argument("--baseline", default=env("BASELINE_PATH", ""))
    p.add_argument("--memory-dir", default=env("ANALYST_MEMORY_DIR", ""),
                   help="Site memory (notes, feedback). Default: the folder holding --reviews-out.")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    args = parse_args(argv)
    alert_files = [p for f in args.alerts for p in _split(f)]
    client = OllamaClient(args.model, args.ollama_url, args.timeout) if args.model else None
    log.info("Analyst reading %s -> %s | %s | advisory only, never changes alerts",
             ", ".join(alert_files), args.out,
             f"Ollama model {args.model} at {args.ollama_url}" if client else "rule-based summaries (no model)")
    done = done_ids(args.out)
    reviewed = done_ids(args.reviews_out) if args.scans_dir else set()
    review_kw = {"alert_files": alert_files, "baseline_path": args.baseline or None,
                 "inventory_path": args.inventory or None, "reviewed": reviewed,
                 "memory_dir": args.memory_dir or os.path.dirname(os.path.abspath(args.reviews_out))}
    status_dir = os.path.dirname(os.path.abspath(args.reviews_out))
    review_kw["status_dir"] = status_dir
    model_info = {"model": args.model or None}
    if args.scans_dir:
        log.info("Network reviews: scans in %s -> %s", args.scans_dir, args.reviews_out)
    if args.once:
        log.info("Wrote %d incident(s)", process(alert_files, args.out, client, window=args.window,
                                                 now=None, done=done))
        if args.scans_dir:
            review_next_scan(args.scans_dir, args.reviews_out, client, **review_kw)
        return 0
    while True:
        try:
            process(alert_files, args.out, client, window=args.window, now=time.time(), done=done,
                    status_dir=status_dir)
            if args.scans_dir:
                review_next_scan(args.scans_dir, args.reviews_out, client, **review_kw)
            write_status(status_dir, "idle", "Watching for new alerts and finished scans.", **model_info)
        except Exception as exc:  # noqa: BLE001 - keep the service alive; the next pass retries
            log.exception("Analyst pass failed")
            write_status(status_dir, "error", f"Last pass failed: {exc}", **model_info)
        time.sleep(args.interval)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
