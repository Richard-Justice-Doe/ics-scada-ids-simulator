"""
ICS assessment scanner: authorized vulnerability assessment entry point.

    python -m scanner.scan --scope 10.20.30.0/24 --i-am-authorized --ticket CHG-1234

Three hard gates run before any packet is sent:
  1. --i-am-authorized (or ICS_SCAN_AUTHORIZED=1): you assert authorization.
  2. --scope CIDR[,CIDR...] (or ICS_SCAN_SCOPE): the only networks touched.
  3. --ticket ID (or ICS_SCAN_TICKET): the change/authorization record this
     scan runs under. It is written to the audit log and the report.
There is no default scope and no default target.

Safe by default for OT: TCP connect scans, modest concurrency, read-only
Modbus probes. The scanner never issues Modbus writes to a live device.
"""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys
import time
from collections import Counter
from pathlib import Path

from scanner import cve_feed
from shared import audit_chain
from scanner.assess import assess, describe
from scanner.discover import PROFILES, discover
from scanner.fingerprint import mac_vendor
from scanner.live import LiveBoard
from scanner.targets import TARGET_NAMES, TARGETS, host_evidence, match, ports_for
from scanner.findings import render_console, render_markdown, utc_now, write_json, write_jsonl
from scanner.inventory import InventoryError, load_inventory
from shared.scope import ScopeError, resolve_scope

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(message)s"

BANNER = """\
================================================================
  ICS ASSESSMENT SCANNER - AUTHORIZED USE ONLY
  Run only against networks you own or are authorized to test.
  Active ICS scanning can disrupt fragile equipment - scope tightly.
================================================================"""


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="scanner.scan",
        description="Authorized ICS asset discovery and weakness assessment.",
        epilog="AUTHORIZED USE ONLY. No default scope; --scope, --i-am-authorized and --ticket are required.",
    )
    p.add_argument("--scope", help="CIDR(s)/host(s), comma or space separated (or ICS_SCAN_SCOPE).")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="Assert you are authorized to assess the scope (or ICS_SCAN_AUTHORIZED=1).")
    p.add_argument("--ticket", default=os.environ.get("ICS_SCAN_TICKET"),
                   help="Change / authorization record ID (or ICS_SCAN_TICKET). Required.")
    p.add_argument("--operator", default=None, help="Who is running the scan (default: OS user).")
    p.add_argument("--allow-large-scope", action="store_true",
                   help="Permit a scope wider than /16 (guards against typos).")
    p.add_argument("--profile", choices=sorted(PROFILES), default="standard",
                   help="standard: ~50 common industrial + IT services; thorough: ~130 services, also on "
                        "firewalled devices; all: every TCP port 1-65535 on every device found.")
    p.add_argument("--ports", help="Comma-separated ports to check instead of the profile's list.")
    p.add_argument("--target", choices=TARGET_NAMES, default="all",
                   help="Custom search: report only this kind of device (servers, access_points, network, "
                        "controllers, cameras, printers, workstations). Every address is still swept.")
    p.add_argument("--live-json", help="Write a live snapshot of what has been found so far (for the console).")
    p.add_argument("--timeout", type=float, default=1.5, help="Per-connection timeout (s).")
    p.add_argument("--workers", type=int, default=512, help="Max connections in flight overall.")
    p.add_argument("--per-host", type=int, default=64,
                   help="Max connections to one device at a time; lower it (e.g. 4-8) for fragile OT devices.")
    p.add_argument("--no-modbus-probe", action="store_true",
                   help="Skip read-only Modbus interrogation (port scan only).")
    p.add_argument("--probe-silent", action="store_true",
                   help="Probe every port even on addresses that never answer (finds hosts behind "
                        "drop-all firewalls; much slower on mostly empty networks).")
    p.add_argument("--inventory", help="site.toml with [[assets]] (names, CPEs, unknown-asset detection).")
    p.add_argument("--cve-cache", help="Offline CVE cache from `python -m scanner.cve_feed update`.")
    p.add_argument("--jsonl", default="logs/scanner/findings.jsonl")
    p.add_argument("--markdown", default="logs/scanner/assessment.md")
    p.add_argument("--devices-json", default="logs/scanner/devices.json",
                   help="Write one summary per device found (used by the web console).")
    p.add_argument("--audit-log", default="logs/scanner/audit.jsonl")
    p.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args(argv)


def _audit(path: str, event: dict) -> None:
    """Hash-chained audit entry (shared/audit_chain.py): later edits to the log are detectable."""
    audit_chain.append(path, {"timestamp": utc_now(), **event})


def _operator(explicit: str | None) -> str:
    if explicit:
        return explicit
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - getuser can fail in minimal containers
        return "unknown"


def _raise_open_file_limit() -> None:
    """Many connections at once need many sockets: lift the soft limit to the hard one."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard == resource.RLIM_INFINITY or hard > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 1 << 20), hard))
    except (ImportError, ValueError, OSError):
        pass  # Windows, or not permitted: the scanner backs off on its own


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    _raise_open_file_limit()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format=LOG_FORMAT)
    print(BANNER, flush=True)

    try:
        scope = resolve_scope(args.scope, authorized=args.i_am_authorized,
                              allow_large=args.allow_large_scope)
    except ScopeError as exc:
        logging.error("%s", exc)
        return 2
    if not (args.ticket and args.ticket.strip()):
        logging.error("Refusing to run: --ticket is required (change / authorization record ID).")
        return 2

    ports = None
    if args.ports:
        try:
            ports = [int(x) for x in args.ports.replace(",", " ").split()]
        except ValueError:
            logging.error("Invalid --ports value: %r", args.ports)
            return 2
        if not ports or any(not 0 < p < 65536 for p in ports):
            logging.error("Ports must be 1-65535")
            return 2

    try:
        inventory = load_inventory(args.inventory) if args.inventory else None
        cache = cve_feed.load_cache(args.cve_cache) if args.cve_cache else None
    except (OSError, ValueError, InventoryError) as exc:
        logging.error("Cannot load inputs: %s", exc)
        return 2
    if cache:
        logging.info("CVE cache %s: %d CVEs, %d KEV entries (generated %s)", args.cve_cache,
                     len(cache.get("cves", [])), len(cache.get("kev", {})), cache.get("generated"))

    if ports is None and args.target != "all":
        ports = ports_for(args.target, PROFILES[args.profile], args.profile)

    operator = _operator(args.operator)
    meta = {"ticket": args.ticket.strip(), "operator": operator}
    if args.target != "all":
        meta["target"] = TARGETS[args.target]["label"]
    logging.info("Authorized scope: %s (%d addresses) | ticket %s | operator %s",
                 scope, scope.size(), meta["ticket"], operator)
    _audit(args.audit_log, {"event": "scan_start", **meta, "scope": str(scope), "profile": args.profile,
                            "ports": ports or (PROFILES[args.profile] if args.profile != "all" else "1-65535"),
                            "target": args.target, "modbus_probe": not args.no_modbus_probe})
    started = time.monotonic()
    if not cache:
        logging.info("No vulnerability database loaded: using built-in checks only "
                     "(run `python -m scanner.cve_feed update --common --oui` for full CVE matching).")

    oui = (cache or {}).get("oui")
    if args.target != "all":
        logging.info("Custom search: %s (%d ports per device)", TARGETS[args.target]["label"], len(ports))
    board = LiveBoard(args.live_json, target=args.target, oui=oui) if args.live_json else None
    try:
        hosts = discover(scope, ports=ports, timeout=args.timeout, workers=args.workers,
                         per_host=args.per_host, probe_modbus_devices=not args.no_modbus_probe,
                         skip_silent=not args.probe_silent, profile=args.profile, board=board)
    finally:
        if board:
            board.close()
    logging.info("Discovery complete: %d device(s) found", len(hosts))

    reasons = {}
    if args.target != "all":
        for host in hosts:
            why = match(args.target, host_evidence(host, mac_vendor(host.mac, oui)))
            if why:
                reasons[host.ip] = why
        logging.info("Custom search: %d of %d device(s) look like %s", len(reasons), len(hosts),
                     TARGETS[args.target]["label"].lower())
        hosts = [h for h in hosts if h.ip in reasons]

    findings = assess(hosts, cve_cache=cache, inventory=inventory)
    devices = describe(hosts, findings, cve_cache=cache, inventory=inventory)
    for d in devices:
        if d["ip"] in reasons:
            d["match_reason"] = reasons[d["ip"]]
    print(render_console(findings, str(scope), meta))

    write_jsonl(findings, args.jsonl)
    write_json(devices, args.devices_json)
    md = Path(args.markdown)
    md.parent.mkdir(parents=True, exist_ok=True)
    md.write_text(render_markdown(findings, str(scope), meta, devices), encoding="utf-8")

    _audit(args.audit_log, {"event": "scan_end", **meta, "scope": str(scope),
                            "sha256": {name: audit_chain.file_sha256(path) for name, path in
                                       (("findings", args.jsonl), ("devices", args.devices_json),
                                        ("report", args.markdown))},
                            "hosts": len(hosts), "findings": len(findings),
                            "by_severity": dict(Counter(f.severity for f in findings)),
                            "duration_s": round(time.monotonic() - started, 1)})
    logging.info("Wrote %s, %s and audit entry in %s", args.jsonl, args.markdown, args.audit_log)
    return 0


if __name__ == "__main__":
    sys.exit(main())
