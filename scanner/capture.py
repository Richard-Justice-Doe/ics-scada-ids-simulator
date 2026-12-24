"""
Passive network assessment from a traffic capture: no packet is ever sent.

Many plants do not allow active scanning (old controllers can crash), but can
provide a capture from a switch mirror (SPAN) port or tap. This reads a pcap /
pcapng file and produces the same results as a scan, so the console's Devices
tab, AI review and progress tracking work unchanged:

  devices    every host that sent traffic, its MAC, the services it answered
             on, who it talked to, and its Modbus clients/servers;
  findings   the scanner's rules applied to the services seen in use, plus
             what only traffic shows: Modbus writes, controller engineering
             commands, scanning, floods (the sensor's detection engine), and
             industrial devices talking to the internet.

    python -m scanner.capture --pcap plant.pcapng --ticket CHG-1 \\
        --jsonl findings.jsonl --devices-json devices.json --markdown report.md

Give the site's site.toml (--site-config) so the engine knows which hosts are
approved to write to controllers; without it every writer is listed for review.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import ipaddress
import json
import logging
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT / "shared", ROOT / "monitor", ROOT):  # the detection engine and its shared modules
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.append(str(_p))

from scanner import cve_feed  # noqa: E402
from scanner.assess import assess, describe  # noqa: E402
from scanner.discover import ICS_PORTS, SERVICE_NAMES, Host  # noqa: E402
from scanner.findings import Finding, render_markdown, utc_now, write_json, write_jsonl  # noqa: E402
from scanner.inventory import InventoryError, load_inventory  # noqa: E402
from scanner.pcapread import CaptureError, packets  # noqa: E402

log = logging.getLogger("ics.capture")

UDP_SERVICES = {
    47808: "BACnet/IP", 20000: "DNP3", 2222: "EtherNet/IP I/O", 44818: "EtherNet/IP (CIP)",
    34964: "PROFINET", 161: "SNMP", 69: "TFTP", 53: "DNS", 123: "NTP", 5353: "mDNS",
}
INDUSTRIAL = set(ICS_PORTS) | {2222, 34964}
MAX_PEERS = 50
MAX_RAW_ALERTS = 5000
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Detection-engine alert -> (title, severity cap, depends on the approved-writer list)
ALERT_FINDINGS = {
    "UNAUTHORIZED_WRITE": ("Modbus write from a host not on the approved list", "HIGH", True),
    "OUT_OF_RANGE": ("Modbus write set a value outside its safe range", "HIGH", False),
    "PROCESS_VALUE_OUT_OF_RANGE": ("Controller reported a value outside its safe range", "MEDIUM", False),
    "DEVICE_RESTART": ("Modbus 'restart communications' command seen", "CRITICAL", False),
    "FORCE_LISTEN_ONLY": ("Modbus 'force listen-only' command seen", "CRITICAL", False),
    "ENGINEERING_COMMAND": ("Controller engineering command (UMAS) from a non-approved host", "CRITICAL", True),
    "RECON_DEVICE_ID": ("Device identification read by a non-engineering host", "MEDIUM", True),
    "RECON_SCAN": ("Modbus scanning pattern (many error replies)", "MEDIUM", False),
    "FLOOD": ("Modbus request flood", "HIGH", False),
    "DIAGNOSTICS": ("Modbus diagnostics command from a non-engineering host", "MEDIUM", True),
}
# Without an approved-writer list the engine cannot tell approved from unapproved: say so, lower severity.
UNCONFIGURED = {
    "UNAUTHORIZED_WRITE": ("Modbus writes seen (no approved-writer list to check against)", "MEDIUM"),
    "ENGINEERING_COMMAND": ("Controller program or mode command seen (UMAS)", "HIGH"),
    "RECON_DEVICE_ID": ("Device identification reads seen", "LOW"),
    "DIAGNOSTICS": ("Modbus diagnostics command seen", "LOW"),
}


def _iso(ts: float | None) -> str | None:
    if not ts:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cap(severity: str, ceiling: str) -> str:
    return severity if SEV_ORDER.get(severity, 9) >= SEV_ORDER[ceiling] else ceiling


class _Where:
    """Classify addresses once: internal device, internet, or neither (multicast, broadcast...)."""

    def __init__(self):
        self._cache: dict[str, str | None] = {}

    def __call__(self, ip: str | None) -> str | None:
        if ip is None:
            return None
        kind = self._cache.get(ip, "?")
        if kind == "?":
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                kind = None
            else:
                if a.is_multicast or a.is_loopback or a.is_unspecified or a.is_reserved:
                    kind = None
                elif a.version == 6 and a.is_link_local:
                    kind = None  # duplicates of the device's real address
                elif a.is_global:
                    kind = "public"
                elif a.is_private or a.is_link_local:
                    kind = "internal"
                else:
                    kind = None
            self._cache[ip] = kind
        return kind


class _Obs:
    __slots__ = ("macs", "arp_mac", "tcp", "udp", "clients", "peers", "public_peers", "public_ics_clients",
                 "modbus_clients", "modbus_servers", "sent", "first", "last")

    def __init__(self):
        self.macs: Counter = Counter()
        self.arp_mac: str | None = None
        self.tcp: dict[int, str] = {}
        self.udp: dict[int, str] = {}
        self.clients: dict[int, set] = defaultdict(set)
        self.peers: set = set()
        self.public_peers: set = set()
        self.public_ics_clients: dict[int, set] = defaultdict(set)
        self.modbus_clients: set = set()
        self.modbus_servers: set = set()
        self.sent = 0
        self.first: float | None = None
        self.last: float | None = None

    def saw(self, ts: float) -> None:
        if ts:
            self.first = ts if self.first is None else min(self.first, ts)
            self.last = ts if self.last is None else max(self.last, ts)


class _AlertCollector:
    """Stands in for the sensor's AlertSink: groups alerts and stamps them with capture time."""

    def __init__(self, clock):
        self.clock = clock
        self.groups: dict[tuple, dict] = {}
        self.raw: list[dict] = []

    def emit(self, alert_type, severity, source_ip, dest_ip, details, *, technique=None, asset=None, extra=None):
        ts = _iso(self.clock()) or utc_now()
        record = {"timestamp": ts, "product": "ics-ids", "sensor": "capture", "alert_type": alert_type,
                  "severity": severity, "source_ip": source_ip, "dest_ip": dest_ip, "asset": asset or dest_ip,
                  "details": details, **({"attack": {"id": technique}} if technique else {}),
                  **{k: v for k, v in (extra or {}).items() if k not in ("values",)}}
        if len(self.raw) < MAX_RAW_ALERTS:
            self.raw.append(record)
        key = (alert_type, source_ip, dest_ip)
        g = self.groups.get(key)
        if g is None:
            self.groups[key] = {"severity": severity, "count": 1, "first": ts, "last": ts, "example": details,
                                "technique": technique}
        else:
            g["count"] += 1
            g["last"] = ts
            if SEV_ORDER.get(severity, 9) < SEV_ORDER.get(g["severity"], 9):
                g["severity"], g["example"] = severity, details
        return record


def default_site_config():
    import site_config
    return site_config.SiteConfig(name="capture")


def load_site_config(path: str | None):
    """The site's site.toml if it parses (authorized writers, register ranges), else neutral defaults."""
    import site_config
    if not path:
        return default_site_config()
    try:
        import tomllib
    except ImportError:  # pragma: no cover - Python < 3.11
        import tomli as tomllib  # type: ignore
    try:
        with open(path, "rb") as handle:
            return site_config.parse(tomllib.load(handle))
    except Exception as exc:  # noqa: BLE001 - an inventory-only file is fine: fall back to defaults
        log.info("No detection settings in %s (%s): every Modbus writer will be listed for review.", path, exc)
        return default_site_config()


# ------------------------------------------------------------------ analysis
class Analysis:
    def __init__(self, obs: dict[str, _Obs], alerts: _AlertCollector, stats: dict, configured: bool):
        self.obs, self.alerts, self.stats, self.configured = obs, alerts, stats, configured


def analyse(handle, *, cfg=None, size: int = 0, progress=None) -> Analysis:
    """Read every packet once; build per-device observations and run the Modbus detection engine."""
    from engine import Detector

    cfg = cfg or default_site_config()
    where = _Where()
    obs: dict[str, _Obs] = defaultdict(_Obs)
    now = {"ts": 0.0}
    collector = _AlertCollector(lambda: now["ts"])
    detector = Detector(cfg, collector, None, clock=lambda: now["ts"],
                        wallclock=lambda: datetime.fromtimestamp(now["ts"] or 0))
    mport = cfg.modbus_port
    count = first = last = 0
    step = max(1, size // 100)
    next_report = step

    for pkt in packets(handle):
        count += 1
        ts = pkt.ts
        now["ts"] = ts
        if ts:
            first = ts if not first else min(first, ts)
            last = max(last, ts)
        if progress and size and count % 2000 == 0:
            pos = handle.tell()
            if pos >= next_report:
                progress(pos, size)
                next_report = pos + step

        if pkt.proto == "arp":
            if where(pkt.src) == "internal" and pkt.src_mac:
                o = obs[pkt.src]
                o.arp_mac, o.sent = pkt.src_mac, o.sent + 1
                o.saw(ts)
            continue
        src_kind, dst_kind = where(pkt.src), where(pkt.dst)
        unicast = not pkt.dst_mac or not int(pkt.dst_mac[:2], 16) & 1
        so = obs[pkt.src] if src_kind == "internal" else None
        do = obs[pkt.dst] if dst_kind == "internal" and unicast else None
        if so is not None:
            so.sent += 1
            so.saw(ts)
            if pkt.src_mac:
                so.macs[pkt.src_mac] += 1
            if dst_kind == "public" and len(so.public_peers) < 1000:
                so.public_peers.add(pkt.dst)
            elif do is not None and len(so.peers) < 1000:
                so.peers.add(pkt.dst)
        if do is not None:
            if src_kind == "public" and len(do.public_peers) < 1000:
                do.public_peers.add(pkt.src)
            elif so is not None and len(do.peers) < 1000:
                do.peers.add(pkt.src)

        if pkt.proto == "tcp":
            # Who is the server: it answered a handshake (SYN+ACK) or sent data from a well-known port.
            if so is not None and ((pkt.flags & 0x12) == 0x12 or (
                    pkt.payload and pkt.sport in SERVICE_NAMES and pkt.dport not in SERVICE_NAMES)):
                so.tcp.setdefault(pkt.sport, SERVICE_NAMES.get(pkt.sport, f"TCP port {pkt.sport}"))
                _client(so, pkt.sport, pkt.dst, dst_kind)
            if pkt.payload and mport in (pkt.sport, pkt.dport):
                if pkt.dport == mport:
                    if do is not None:
                        do.modbus_clients.add(pkt.src)
                    if so is not None:
                        so.modbus_servers.add(pkt.dst)
                try:
                    detector.process_segment(pkt.src, pkt.sport, pkt.dst, pkt.dport, pkt.seq, pkt.payload, now=ts)
                except Exception:  # noqa: BLE001 - one malformed packet must not stop the analysis
                    log.debug("Detector skipped a packet", exc_info=True)
        elif pkt.proto == "udp" and so is not None:
            if pkt.sport in UDP_SERVICES and (pkt.dport not in UDP_SERVICES or pkt.dport == pkt.sport):
                so.udp.setdefault(pkt.sport, UDP_SERVICES[pkt.sport])
                if unicast:
                    _client(so, pkt.sport, pkt.dst, dst_kind)

    detector.tick(last or 0.0)
    if progress and size:
        progress(size, size)
    stats = {"packets": count, "first": _iso(first), "last": _iso(last), "bytes": size}
    return Analysis(dict(obs), collector, stats, configured=bool(cfg.authorized_writers))


def _client(server: _Obs, port: int, client: str, kind: str | None) -> None:
    if kind is None:
        return
    if len(server.clients[port]) < MAX_PEERS:
        server.clients[port].add(client)
    if kind == "public" and port in INDUSTRIAL:
        server.public_ics_clients[port].add(client)


def _ip_key(ip: str):
    a = ipaddress.ip_address(ip)
    return (a.version, int(a))


def _list(ips, limit: int = 5) -> str:
    ips = sorted(ips, key=_ip_key)
    more = len(ips) - limit
    return ", ".join(ips[:limit]) + (f" and {more} more" if more > 0 else "")


def build_hosts(analysis: Analysis) -> list[Host]:
    """Hosts that sent traffic. A MAC is trusted from ARP, or if it is not a router's (shared by many IPs)."""
    mac_ips: dict[str, set] = defaultdict(set)
    for ip, o in analysis.obs.items():
        for mac in o.macs:
            mac_ips[mac].add(ip)
    hosts = []
    for ip, o in sorted(analysis.obs.items(), key=lambda kv: _ip_key(kv[0])):
        if not o.sent:
            continue  # only ever addressed (e.g. by a scanner): not proof the device exists
        mac = o.arp_mac
        if mac is None and o.macs:
            common = o.macs.most_common(1)[0][0]
            mac = common if len(mac_ips[common]) <= 2 else None
        host = Host(ip=ip, mac=mac, found_by=["capture"], answered=True)
        host.open_ports = {**o.udp, **o.tcp}
        hosts.append(host)
    return hosts


def capture_findings(analysis: Analysis, hosts: list[Host], *, cve_cache=None, inventory=None) -> list[Finding]:
    findings = assess(hosts, cve_cache=cve_cache, inventory=inventory)
    obs = analysis.obs
    for f in findings:  # the scanner's wording assumes it connected; say what the capture showed instead
        o = obs.get(f.host)
        if f.title.endswith("service reachable"):
            users = o.clients.get(f.port) if o else None
            f.detail = (f"Port {f.port} ({f.title[:-len(' service reachable')]}) was seen answering in the traffic "
                        "capture." + (f" Used by: {_list(users)}." if users else ""))
        elif f.title.startswith("Device found"):
            f.detail = ("Seen in the traffic capture only as a client. It may offer services that were not "
                        "used while the capture was running.")
        elif f.title.startswith("Modbus/TCP has no authentication") and o and o.modbus_clients:
            f.detail += f" Modbus clients seen in the capture: {_list(o.modbus_clients, 10)}."
            f.evidence = {**(f.evidence or {}), "modbus_clients": sorted(o.modbus_clients, key=_ip_key)}

    for ip, o in obs.items():
        if not o.sent:
            continue
        served_ics = sorted((set(o.tcp) | set(o.udp)) & INDUSTRIAL)
        for port, clients in sorted(o.public_ics_clients.items()):
            findings.append(Finding(
                host=ip, port=port, title="Industrial protocol used from the internet", severity="CRITICAL",
                category="exposure",
                detail=f"{SERVICE_NAMES.get(port) or UDP_SERVICES.get(port) or port} on this device answered "
                       f"internet addresses: {_list(clients)}. Anyone on the internet who can reach it can "
                       "usually read and change the process.",
                recommendation="Block the port at the site firewall now; provide remote access only through a "
                               "VPN or jump host with MFA.",
                evidence={"internet_clients": sorted(clients, key=_ip_key)[:20]}))
        if o.public_peers and (served_ics or o.modbus_servers):
            server = bool(served_ics)
            findings.append(Finding(
                host=ip, port=served_ics[0] if served_ics else 0,
                title="Industrial device talks to the internet" if server
                else "Industrial control workstation talks to the internet",
                severity="HIGH" if server else "MEDIUM", category="exposure",
                detail=f"Exchanged traffic with {len(o.public_peers)} internet address(es): "
                       f"{_list(o.public_peers)}. "
                       + ("Controllers should not reach the internet directly." if server else
                          "This host sends commands to controllers; internet access gives malware a path in."),
                recommendation="Find out which service this is (vendor cloud, updates, remote support). Route "
                               "what is needed through the DMZ and block the rest at the firewall.",
                evidence={"internet_peers": sorted(o.public_peers, key=_ip_key)[:20]}))
        if o.modbus_clients:
            findings.append(Finding(
                host=ip, port=502, title="Modbus clients seen", severity="INFO", category="discovery",
                detail=f"Hosts that sent Modbus requests to this device: {_list(o.modbus_clients, 20)}.",
                recommendation="Confirm each is an approved HMI, historian or engineering station, then allow "
                               "port 502 only from them.",
                evidence={"modbus_clients": sorted(o.modbus_clients, key=_ip_key)}))

    for (kind, src, dst), g in sorted(analysis.alerts.groups.items()):
        if kind not in ALERT_FINDINGS:
            continue
        title, ceiling, needs_list = ALERT_FINDINGS[kind]
        note = ""
        if needs_list and not analysis.configured:
            title, ceiling = UNCONFIGURED[kind]
            note = (" No list of approved HMI / engineering hosts was given (authorized_writers in site.toml), "
                    "so approved and unapproved hosts cannot be told apart: confirm this one.")
        times = f"{g['count']} time(s) between {g['first']} and {g['last']}" if g["count"] > 1 else f"at {g['first']}"
        findings.append(Finding(
            host=dst if where_ok(dst) else src, port=502, title=title, severity=_cap(g["severity"], ceiling),
            category="traffic",
            detail=f"From {src} to {dst}, {times}. Example: {g['example']}.{note}",
            recommendation="Ask operations whether this was planned work by an approved engineer or HMI. If "
                           "not, treat it as a security incident and keep the capture as evidence.",
            evidence={"source": src, "target": dst, "count": g["count"], "first_seen": g["first"],
                      "last_seen": g["last"], "alert_type": kind,
                      **({"attack": g["technique"]} if g["technique"] else {})}))
    findings.sort(key=lambda f: f.sort_key())
    return findings


def where_ok(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def device_records(analysis: Analysis, hosts: list[Host], findings: list[Finding], *, cve_cache=None,
                   inventory=None) -> list[dict]:
    devices = describe(hosts, findings, cve_cache=cve_cache, inventory=inventory)
    for d in devices:
        o = analysis.obs[d["ip"]]
        d.update({
            # Only peers that are themselves live: a SYN to a dead address is not a conversation.
            "talks_to": sorted((p for p in o.peers if analysis.obs.get(p) and analysis.obs[p].sent),
                               key=_ip_key)[:MAX_PEERS],
            "internet_peers": len(o.public_peers),
            "packets_sent": o.sent,
            "first_seen": _iso(o.first), "last_seen": _iso(o.last),
            "modbus_clients": sorted(o.modbus_clients, key=_ip_key),
            "modbus_servers": sorted(o.modbus_servers, key=_ip_key),
        })
        if o.modbus_servers and not o.tcp and not o.udp:  # only a client: what it talks to says what it is
            d["type"] = "Modbus client (HMI, SCADA or engineering station)"
    return devices


# ------------------------------------------------------------------ command line
def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _audit(path: str | None, record: dict) -> None:
    if path:
        from shared import audit_chain
        audit_chain.append(path, {"timestamp": utc_now(), **record})


def _sha(path: str | None) -> str | None:
    if not path:
        return None
    from shared.audit_chain import file_sha256
    return file_sha256(path)


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Passive assessment of a traffic capture (sends nothing).")
    p.add_argument("--pcap", required=True, help="pcap or pcapng file")
    p.add_argument("--name", help="Name to show for the capture (default: the file name)")
    p.add_argument("--ticket", required=True, help="Approval / ticket number for this analysis")
    p.add_argument("--operator")
    p.add_argument("--jsonl", required=True)
    p.add_argument("--devices-json", required=True)
    p.add_argument("--markdown", required=True)
    p.add_argument("--alerts-jsonl", help="Write the detection engine's individual alerts here")
    p.add_argument("--audit-log")
    p.add_argument("--inventory", help="inventory.toml / site.toml: names devices, flags unknown ones")
    p.add_argument("--site-config", help="site.toml with authorized_writers and register ranges")
    p.add_argument("--cve-cache")
    p.add_argument("--delete-after", action="store_true", help="Delete the capture file when done")
    return p.parse_args(argv)


def main(argv=None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout)
    args = parse_args(argv)
    name = args.name or os.path.basename(args.pcap)
    operator = args.operator or getpass.getuser()
    try:
        try:
            inventory = load_inventory(args.inventory) if args.inventory else None
            cache = cve_feed.load_cache(args.cve_cache) if args.cve_cache else None
        except (OSError, ValueError, InventoryError) as exc:
            log.error("Cannot load inputs: %s", exc)
            return 2
        cfg = load_site_config(args.site_config or args.inventory)
        size = os.path.getsize(args.pcap)
        sha = _sha256(args.pcap)
        log.info("Passive analysis of %s (%.1f MB) | ticket %s | operator %s | nothing is sent to the network",
                 name, size / 1e6, args.ticket, operator)
        log.info("Approved Modbus writers: %s", ", ".join(sorted(cfg.authorized_writers)) or
                 "not configured (every writer is listed for review)")
        log.info("Stage: Reading traffic capture")
        with open(args.pcap, "rb") as handle:
            analysis = analyse(handle, cfg=cfg, size=size,
                               progress=lambda done, total: log.info("Progress: %d/%d", done, total))
        stats = analysis.stats
        log.info("Read %d packets (%s to %s)", stats["packets"], stats["first"] or "?", stats["last"] or "?")
        hosts = build_hosts(analysis)
        log.info("Found %d live device(s) in the capture", len(hosts))
        findings = capture_findings(analysis, hosts, cve_cache=cache, inventory=inventory)
        devices = device_records(analysis, hosts, findings, cve_cache=cache, inventory=inventory)

        write_jsonl(findings, args.jsonl)
        write_json(devices, args.devices_json)
        if args.alerts_jsonl:
            Path(args.alerts_jsonl).write_text("".join(json.dumps(a, default=str) + "\n"
                                                       for a in analysis.alerts.raw), encoding="utf-8")
        scope = f"capture: {name}"
        report = render_markdown(findings, scope, {"ticket": args.ticket, "operator": operator}, devices)
        head, _, rest = report.partition("\n")
        note = (f"\n> Passive analysis of the traffic capture **{name}** ({stats['packets']:,} packets, "
                f"{stats['first'] or '?'} to {stats['last'] or '?'}, SHA-256 `{sha[:16]}…`). No packets were "
                "sent to the network. Only devices and services that were active during the capture appear.\n")
        Path(args.markdown).write_text(head + "\n" + note + rest, encoding="utf-8")
        _audit(args.audit_log, {"event": "capture_analysis", "ticket": args.ticket, "operator": operator,
                                "file": name, "sha256": sha, "bytes": size, "packets": stats["packets"],
                                "devices": len(devices), "findings": len(findings),
                                "result_sha256": {"findings": _sha(args.jsonl), "devices": _sha(args.devices_json),
                                                  "report": _sha(args.markdown)}})
        log.info("Done: %d devices, %d findings (%d above INFO)", len(devices), len(findings),
                 sum(f.severity != "INFO" for f in findings))
        return 0
    except CaptureError as exc:
        log.error("%s", exc)
        return 2
    except OSError as exc:
        log.error("Cannot read the capture: %s", exc)
        return 2
    finally:
        if args.delete_after:
            try:
                os.remove(args.pcap)
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main())
