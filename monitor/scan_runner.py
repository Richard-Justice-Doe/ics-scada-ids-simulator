"""
Runs the scanner CLI (scanner/scan.py) for the web console's "Scan now" button.

The console never scans on its own: a scan starts only when a user clicks
the button, confirms, and passes every check below. The scanner CLI then
applies its own gates (scope, authorization, ticket) and writes its audit log.

Server-side checks:
  * scanning must be enabled (SCAN_ENABLED=1);
  * targets must be inside the allowed networks. By default ("auto") that is
    any private network (10.x, 172.16-31.x, 192.168.x, ...) plus whatever
    network this machine is connected to, so no IP addresses are hard-coded.
    Public internet addresses are refused unless an administrator lists them
    in SCAN_ALLOWED_SCOPES, which can also narrow scanning to specific ranges;
  * the user must tick "I am authorized" and give a ticket number;
  * only one scan runs at a time. There is no time limit unless an
    administrator sets SCAN_MAX_SECONDS (a scan can always be stopped).

Uploaded traffic captures (start_capture) run scanner/capture.py the same way
and produce the same result folder, but send nothing to the network.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scanner.localnet import PRIVATE_NETWORKS, local_networks
from scanner.targets import TARGETS
from scanner.targets import options as target_options
from shared.scope import MAX_HOSTS_DEFAULT, Scope, ScopeError

TICKET_RE = re.compile(r"^[A-Za-z0-9._:/#-]{1,64}$")
SCAN_ID_RE = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{6}$")
LOG_LINES = 400
RESCAN_MAX_DAYS = 30
PROFILE_NAMES = ("all", "standard", "thorough")
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
CAPTURE_EXTENSIONS = (".pcap", ".pcapng", ".cap")
CAPTURE_MAGICS = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
                  b"\x0a\x0d\x0d\x0a"}


class ScanError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ScanManager:
    def __init__(
        self,
        output_dir: str,
        allowed_scopes: str = "auto",
        *,
        scanner_home: str,
        default_scope: str = "",
        inventory: str | None = None,
        cve_cache: str | None = None,
        ports: str | None = None,
        max_seconds: float = 0,
        python: str = sys.executable,
        detect=local_networks,
        site: str = "",
    ):
        self.site = site  # stamped into every scan's meta.json (multi-site)
        self.detected = detect()
        spec = (allowed_scopes or "").strip()
        if spec.lower() in ("", "auto"):
            self.allowed_auto = True
            nets = list(PRIVATE_NETWORKS) + [
                n for n in self.detected
                if not any(n.version == p.version and n.subnet_of(p) for p in PRIVATE_NETWORKS)]
            self.allowed = Scope(nets)
            self.allowed_label = "any private network (10.x, 172.16-31.x, 192.168.x) or a network this machine is on"
        else:
            self.allowed_auto = False
            self.allowed = Scope.parse(spec, allow_large=True)
            self.allowed_label = str(self.allowed)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.scanner_home = str(scanner_home)
        # Suggest the network(s) this machine is on, if they are allowed and not too big.
        suggestions = [n for n in self.detected
                       if n.num_addresses <= MAX_HOSTS_DEFAULT and self._allowed(n)]
        self.default_scope = default_scope or ", ".join(str(n) for n in suggestions)
        self.inventory = inventory if inventory and os.path.exists(inventory) else None
        self.cve_cache = cve_cache  # checked at each scan: it can be downloaded later
        self.vulndb = VulnDbUpdater(cve_cache, scanner_home=scanner_home, inventory=self.inventory,
                                    python=python) if cve_cache else None
        self.ports = ports
        self.max_seconds = max_seconds
        self.python = python
        self._lock = threading.Lock()
        self._current: dict | None = None
        self._log: deque[str] = deque(maxlen=LOG_LINES)
        self._proc: subprocess.Popen | None = None

    # ---------------------------------------------------------------- info
    def config(self) -> dict:
        return {
            "enabled": True,
            "default_scope": self.default_scope,
            "allowed_scopes": self.allowed_label,
            "detected_networks": [str(n) for n in self.detected],
            "inventory": bool(self.inventory),
            "cve_cache": bool(self.cve_cache and os.path.exists(self.cve_cache)),
            "vulndb": self.vulndb is not None,
            "profiles": list(PROFILE_NAMES),
            "targets": target_options(),
        }

    def _allowed(self, net) -> bool:
        return any(net.version == a.version and net.subnet_of(a) for a in self.allowed.networks)

    def status(self) -> dict:
        with self._lock:
            if self._current is None:
                return {"status": "idle"}
            current = {**self._current, "log": list(self._log)}
        if current.get("kind") == "scan":
            current["live"] = self.live(current["id"])
        return current

    def live(self, scan_id: str) -> dict | None:
        """What the running scan has found so far (scanner/live.py), or None."""
        if not SCAN_ID_RE.match(scan_id or ""):
            return None
        try:
            return json.loads((self.output_dir / scan_id / "live.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def history(self, limit: int = 20) -> list[dict]:
        out = []
        for path in sorted(self.output_dir.iterdir(), reverse=True):
            meta_file = path / "meta.json"
            if path.is_dir() and SCAN_ID_RE.match(path.name) and meta_file.exists():
                try:
                    out.append(json.loads(meta_file.read_text(encoding="utf-8")))
                except (OSError, json.JSONDecodeError):
                    continue
            if len(out) >= limit:
                break
        return out

    def _scan_dir(self, scan_id: str) -> Path:
        if not SCAN_ID_RE.match(scan_id or ""):
            raise ScanError("Unknown scan.", 404)
        path = self.output_dir / scan_id
        if not (path / "meta.json").exists():
            raise ScanError("Unknown scan.", 404)
        return path

    def results(self, scan_id: str) -> dict:
        path = self._scan_dir(scan_id)
        meta = json.loads((path / "meta.json").read_text(encoding="utf-8"))
        findings = self._read_findings(path)
        findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.get("severity"), 9), f.get("host", ""), f.get("port", 0)))
        devices = None
        try:
            devices = json.loads((path / "devices.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass  # scans from before device summaries existed
        return {"scan": meta, "findings": findings, "devices": devices}

    def report_path(self, scan_id: str) -> Path:
        path = self._scan_dir(scan_id) / "assessment.md"
        if not path.exists():
            raise ScanError("This scan has no report.", 404)
        return path

    @staticmethod
    def _read_findings(path: Path) -> list[dict]:
        findings = []
        try:
            with open(path / "findings.jsonl", encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        try:
                            findings.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
        except FileNotFoundError:
            pass
        return findings

    # ------------------------------------------------------------- control
    def validate(self, scope_text: str, ticket: str, authorized: bool) -> Scope:
        if not authorized:
            raise ScanError("Tick the box to confirm you are authorized to scan these addresses.")
        ticket = (ticket or "").strip()
        if not TICKET_RE.match(ticket):
            raise ScanError("Enter the approval / ticket number (letters, numbers and - _ . : / # only).")
        try:
            scope = Scope.parse(scope_text or "")
        except ScopeError as exc:
            raise ScanError(f"Addresses not valid: {exc}") from exc
        for net in scope.networks:
            if not self._allowed(net):
                if self.allowed_auto and (net.network_address.is_loopback or net.network_address.is_link_local
                                          or net.network_address.is_multicast or net.network_address.is_reserved):
                    raise ScanError(f"{net} is not a network of devices (loopback, link-local, multicast or "
                                    "reserved addresses). Enter the address range of the network to assess.")
                if self.allowed_auto:
                    raise ScanError(f"{net} is a public internet address. This console only scans private "
                                    "company networks; an administrator can allow other ranges with "
                                    "SCAN_ALLOWED_SCOPES.")
                raise ScanError(f"{net} is outside the networks this console may scan ({self.allowed_label}).")
        return scope

    def start(self, *, scope_text: str, ticket: str, authorized: bool, operator: str,
              gentle: bool = True, modbus_probe: bool = True, profile: str = "standard",
              target: str = "all", extra_meta: dict | None = None) -> dict:
        scope = self.validate(scope_text, ticket, authorized)
        ticket = ticket.strip()
        if profile not in PROFILE_NAMES:
            raise ScanError("Choose Standard, Thorough or All ports.")
        if target not in TARGETS:
            raise ScanError("Choose what to look for from the list.")
        with self._lock:
            if self._current and self._current["status"] == "running":
                raise ScanError("A scan is already running. Wait for it to finish or cancel it.", 409)
            scan_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
            scan_dir = self.output_dir / scan_id
            scan_dir.mkdir(parents=True)

            cmd = [
                self.python, "-m", "scanner.scan",
                "--scope", ",".join(str(n) for n in scope.networks),
                "--i-am-authorized", "--ticket", ticket, "--operator", operator,
                "--jsonl", str(scan_dir / "findings.jsonl"),
                "--markdown", str(scan_dir / "assessment.md"),
                "--devices-json", str(scan_dir / "devices.json"),
                "--audit-log", str(self.output_dir / "audit.jsonl"),
                "--profile", profile,
                "--target", target,
                "--live-json", str(scan_dir / "live.json"),
            ]
            if gentle:
                # Few connections to any one device at a time (fragile PLCs), many devices in parallel.
                cmd += ["--workers", "512", "--per-host", "16", "--timeout", "1"]
            else:
                cmd += ["--workers", "1024", "--per-host", "128", "--timeout", "1"]
            if not modbus_probe:
                cmd.append("--no-modbus-probe")
            if self.ports:
                cmd += ["--ports", self.ports]
            if self.inventory:
                cmd += ["--inventory", self.inventory]
            if self.cve_cache and os.path.exists(self.cve_cache):
                cmd += ["--cve-cache", self.cve_cache]

            meta = {
                "id": scan_id, "status": "running", "kind": "scan", "scope": str(scope),
                "addresses": sum(1 for _ in scope.hosts()),  # usable addresses, as the scanner counts them
                "ticket": ticket, "operator": operator, "gentle": gentle, "modbus_probe": modbus_probe,
                "profile": profile, "target": target, "target_label": TARGETS[target]["label"],
                "started": _utc(), "finished": None, "returncode": None, "summary": None,
                **({"site": self.site} if self.site else {}),
                **(extra_meta or {}),
            }
            return self._launch(scan_dir, cmd, meta)

    def rescan(self, scan_id: str, ip: str, *, operator: str) -> dict:
        """Scan one device of a finished scan again, under that scan's ticket and settings
        (for checking a fix straight away). Only recent scans, only devices that scan found."""
        path = self._scan_dir(scan_id)
        meta = json.loads((path / "meta.json").read_text(encoding="utf-8"))
        if meta.get("kind", "scan") != "scan" or meta.get("status") != "done":
            raise ScanError("Only devices from a finished active scan can be re-scanned.")
        try:
            devices = json.loads((path / "devices.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            devices = []
        if ip not in {d.get("ip") for d in devices if isinstance(d, dict)}:
            raise ScanError("That device is not in this scan.")
        try:
            started = datetime.strptime(meta.get("started", ""), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            started = None
        if started is None or datetime.now(timezone.utc) - started > timedelta(days=RESCAN_MAX_DAYS):
            raise ScanError(f"This scan is older than {RESCAN_MAX_DAYS} days, so its approval may have ended. "
                            "Start a new scan with a current ticket instead.")
        return self.start(scope_text=ip, ticket=meta.get("ticket", ""), authorized=True, operator=operator,
                          gentle=meta.get("gentle", True), modbus_probe=meta.get("modbus_probe", True),
                          profile=meta.get("profile", "standard"), target="all",
                          extra_meta={"rescan_of": scan_id, "rescan_ip": ip})

    def start_capture(self, upload, *, ticket: str, authorized: bool, operator: str) -> dict:
        """Analyse an uploaded pcap/pcapng passively (scanner/capture.py). Nothing is sent to the network.

        `upload` is a werkzeug FileStorage. The file is stored inside the result folder under a fixed
        name and deleted when the analysis ends; only the results are kept.
        """
        if not authorized:
            raise ScanError("Tick the box to confirm you are authorized to analyse this traffic.")
        ticket = (ticket or "").strip()
        if not TICKET_RE.match(ticket):
            raise ScanError("Enter the approval / ticket number (letters, numbers and - _ . : / # only).")
        filename = Path(str(getattr(upload, "filename", "") or "")).name
        if not filename:
            raise ScanError("Choose a capture file (.pcap or .pcapng).")
        if not filename.lower().endswith(CAPTURE_EXTENSIONS):
            raise ScanError("Choose a .pcap, .pcapng or .cap file (save the capture from Wireshark or tcpdump).")
        name = re.sub(r"[^\w.\- ()]", "_", filename)[:120]
        with self._lock:
            if self._current and self._current["status"] == "running":
                raise ScanError("A scan or capture analysis is already running. Wait for it to finish.", 409)
            scan_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
            scan_dir = self.output_dir / scan_id
            scan_dir.mkdir(parents=True)
            pcap = scan_dir / "capture.pcap"
            try:
                upload.save(str(pcap))
                with open(pcap, "rb") as handle:
                    head = handle.read(4)
                if head not in CAPTURE_MAGICS:
                    raise ScanError("That file is not a pcap or pcapng capture. In Wireshark use "
                                    "File > Save As and choose pcapng.")
            except BaseException:
                shutil.rmtree(scan_dir, ignore_errors=True)
                raise
            size = pcap.stat().st_size
            cmd = [
                self.python, "-m", "scanner.capture", "--pcap", str(pcap), "--name", name,
                "--ticket", ticket, "--operator", operator,
                "--jsonl", str(scan_dir / "findings.jsonl"),
                "--markdown", str(scan_dir / "assessment.md"),
                "--devices-json", str(scan_dir / "devices.json"),
                "--alerts-jsonl", str(scan_dir / "alerts.jsonl"),
                "--audit-log", str(self.output_dir / "audit.jsonl"),
                "--delete-after",
            ]
            if self.inventory:
                cmd += ["--inventory", self.inventory, "--site-config", self.inventory]
            if self.cve_cache and os.path.exists(self.cve_cache):
                cmd += ["--cve-cache", self.cve_cache]
            meta = {
                "id": scan_id, "status": "running", "kind": "capture", "scope": f"capture: {name}",
                "capture_file": name, "capture_bytes": size, "addresses": 0,
                "ticket": ticket, "operator": operator,
                "started": _utc(), "finished": None, "returncode": None, "summary": None,
                **({"site": self.site} if self.site else {}),
            }
            return self._launch(scan_dir, cmd, meta)

    def _launch(self, scan_dir: Path, cmd: list[str], meta: dict) -> dict:
        """Start the job's child process and watch it (caller holds the lock)."""
        self._current = meta
        self._log = deque(maxlen=LOG_LINES)
        self._write_meta(scan_dir, meta)
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(
            p for p in (self.scanner_home, os.environ.get("PYTHONPATH", "")) if p)}
        self._proc = subprocess.Popen(
            cmd, cwd=scan_dir, env=env, text=True, bufsize=1,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        threading.Thread(target=self._watch, args=(self._proc, scan_dir, meta, self._log),
                         name=f"{meta.get('kind', 'scan')}-{meta['id']}", daemon=True).start()
        return dict(meta)

    def cancel(self) -> dict:
        with self._lock:
            if not self._current or self._current["status"] != "running" or self._proc is None:
                raise ScanError("No scan is running.", 409)
            self._current["status"] = "cancelled"
            self._proc.terminate()
            return dict(self._current)

    def _watch(self, proc: subprocess.Popen, scan_dir: Path, meta: dict, log: deque) -> None:
        def on_timeout():
            with self._lock:
                if meta["status"] == "running":
                    meta["status"] = "timed_out"
            proc.kill()

        timer = None
        if self.max_seconds and self.max_seconds > 0:  # optional administrator limit
            timer = threading.Timer(self.max_seconds, on_timeout)
            timer.daemon = True
            timer.start()
        assert proc.stdout is not None
        for line in proc.stdout:
            log.append(line.rstrip("\n"))
        returncode = proc.wait()
        if timer:
            timer.cancel()

        findings = self._read_findings(scan_dir)
        with self._lock:
            if meta["status"] == "running":
                meta["status"] = "done" if returncode == 0 else "failed"
            meta["returncode"] = returncode
            meta["finished"] = _utc()
            meta["summary"] = {
                "findings": len(findings),
                "hosts": len({f.get("host") for f in findings}),
                "by_severity": dict(Counter(f.get("severity", "INFO") for f in findings)),
            }
            if meta["status"] == "failed":
                meta["error"] = next((l for l in reversed(log) if "ERROR" in l), "The scanner exited with an error.")
        (scan_dir / "scan.log").write_text("\n".join(log) + "\n", encoding="utf-8")
        self._write_meta(scan_dir, meta)

    @staticmethod
    def _write_meta(scan_dir: Path, meta: dict) -> None:
        tmp = scan_dir / "meta.json.tmp"
        tmp.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        os.replace(tmp, scan_dir / "meta.json")


class VulnDbUpdater:
    """Downloads the vulnerability database for the console's "Update now" button.

    Runs `scanner.cve_feed update --common --oui` (plus inventory CPEs) as a
    child process: NVD CVEs for common server software, the CISA Known
    Exploited Vulnerabilities list and the IEEE network-card maker list.
    Needs internet access; set NVD_API_KEY for a faster download.
    """

    def __init__(self, cache_path: str, *, scanner_home: str, inventory: str | None = None,
                 python: str = sys.executable):
        self.cache_path = cache_path
        self.scanner_home = str(scanner_home)
        self.inventory = inventory
        self.python = python
        self._lock = threading.Lock()
        self._job: dict | None = None
        self._log: deque[str] = deque(maxlen=200)

    def _summary(self) -> dict:
        from scanner.cve_feed import meta_path
        try:
            return {"exists": True, **json.loads(meta_path(self.cache_path).read_text(encoding="utf-8"))}
        except (OSError, json.JSONDecodeError):
            return {"exists": os.path.exists(self.cache_path)}

    def status(self) -> dict:
        with self._lock:
            job = dict(self._job) if self._job else None
            log = list(self._log)
        return {**self._summary(), "job": job, "log": log[-12:]}

    def start(self) -> dict:
        with self._lock:
            if self._job and self._job["status"] == "running":
                raise ScanError("The vulnerability data is already being updated.", 409)
            cmd = [self.python, "-m", "scanner.cve_feed", "update", "--common", "--oui", "--out", self.cache_path]
            if self.inventory:
                cmd += ["--from-inventory", self.inventory]
            env = {**os.environ, "PYTHONPATH": os.pathsep.join(
                p for p in (self.scanner_home, os.environ.get("PYTHONPATH", "")) if p)}
            self._log = deque(maxlen=200)
            self._job = {"status": "running", "started": _utc(), "finished": None, "error": None}
            proc = subprocess.Popen(cmd, env=env, text=True, bufsize=1,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            job, log = self._job, self._log
            threading.Thread(target=self._watch, args=(proc, job, log), name="vulndb-update", daemon=True).start()
            return dict(job)

    def _watch(self, proc: subprocess.Popen, job: dict, log: deque) -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            log.append(line.rstrip("\n"))
        code = proc.wait()
        with self._lock:
            job["finished"] = _utc()
            job["status"] = "done" if code == 0 else "failed"
            if code != 0:
                job["error"] = next((l.split("] ", 1)[-1] for l in reversed(log) if "ERROR" in l),
                                    "The download failed. Check that this machine can reach the internet.")
