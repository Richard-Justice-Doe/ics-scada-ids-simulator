"""
Live view of a running scan: what has been found so far, written as a small
JSON snapshot (atomically, at most about once a second) for the web console.

    {"updated": "...Z", "target": "servers", "devices": [
        {"ip", "mac", "vendor", "name", "ports": [{"port", "service"}], "type",
         "match", "state": "found" | "checking" | "done", "seen": <seconds since start>}]}

"match" is the custom-search evidence (scanner.targets.match), or null while
the device is still being checked / when it does not match.
"""
from __future__ import annotations

import ipaddress
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from scanner.fingerprint import guess_type, mac_vendor
from scanner.targets import host_evidence, match

FLUSH_SECONDS = 1.0


class LiveBoard:
    def __init__(self, path: str | os.PathLike, *, target: str = "all", oui: dict | None = None):
        self.path = Path(path)
        self.target = target
        self.oui = oui
        self.started = time.monotonic()
        self._devices: dict[str, dict] = {}
        self._lock = threading.Lock()
        self._dirty = True
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="live-board", daemon=True)
        self._thread.start()

    # ------------------------------------------------------------ updates
    def _device(self, ip: str) -> dict:
        d = self._devices.get(ip)
        if d is None:
            d = self._devices[ip] = {"ip": ip, "mac": None, "vendor": None, "name": None, "ports": {},
                                     "type": None, "match": None, "state": "found",
                                     "seen": round(time.monotonic() - self.started, 1)}
        return d

    def found(self, ip: str, mac: str | None = None) -> None:
        with self._lock:
            d = self._device(ip)
            if mac and not d["mac"]:
                d["mac"], d["vendor"] = mac, mac_vendor(mac, self.oui)
            self._dirty = True

    def checking(self, ips) -> None:
        with self._lock:
            for ip in ips:
                self._device(ip)["state"] = "checking"
            self._dirty = True

    def port(self, ip: str, port: int, service: str | None) -> None:
        with self._lock:
            d = self._device(ip)
            d["ports"][port] = service
            d["type"] = guess_type(set(d["ports"]), {})
            self._dirty = True

    def host(self, host, *, done: bool = True) -> None:
        """Everything known about a scanner.discover.Host (after services and names)."""
        with self._lock:
            d = self._device(host.ip)
            if host.mac:
                d["mac"], d["vendor"] = host.mac, mac_vendor(host.mac, self.oui)
            d["name"] = host.hostname or host.netbios_name or host.mdns_name or d["name"]
            d["ports"] = dict(host.open_ports)
            d["type"] = guess_type(set(host.open_ports), host.services)
            if host.role == "gateway":
                d["type"] = "Network gateway (router)"
            d["match"] = match(self.target, host_evidence(host, d["vendor"]))
            if done:
                d["state"] = "done"
            self._dirty = True

    def remove(self, ip: str) -> None:
        with self._lock:
            self._devices.pop(ip, None)
            self._dirty = True

    def close(self) -> None:
        self._stop.set()
        self._thread.join(5)
        self.flush()

    # ------------------------------------------------------------- output
    def snapshot(self) -> dict:
        with self._lock:
            devices = []
            for d in sorted(self._devices.values(), key=lambda x: _ip_key(x["ip"])):
                devices.append({**d, "ports": [{"port": p, "service": s} for p, s in sorted(d["ports"].items())]})
            self._dirty = False
        return {"updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "target": self.target, "devices": devices}

    def flush(self) -> None:
        data = self.snapshot()
        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            tmp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass  # the live view is a convenience; the scan must not fail over it

    def _loop(self) -> None:
        while not self._stop.wait(FLUSH_SECONDS):
            if self._dirty:
                self.flush()


def _ip_key(ip: str):
    try:
        addr = ipaddress.ip_address(ip)
        return (addr.version, int(addr), "")
    except ValueError:
        return (9, 0, ip)
