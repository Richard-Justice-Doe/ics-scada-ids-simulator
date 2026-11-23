"""
Detection engine: Modbus/TCP rules, baseline anomalies and rate analytics.

Pure logic with no packet-capture dependency, so it is unit-testable and can
be fed from scapy (detector.py), a pcap replay, or another sensor.

Rules (MITRE ATT&CK for ICS technique in brackets):
  UNAUTHORIZED_WRITE        write FC from a host not in authorized_writers   [T0855]
  OUT_OF_RANGE              write sets a register outside its safe range     [T0836]
  PROCESS_VALUE_OUT_OF_RANGE PLC reports a value outside its safe range
  DEVICE_RESTART            FC8 restart-communications                        [T0816]
  FORCE_LISTEN_ONLY         FC8 force-listen-only (takes device off-line)     [T0814]
  ENGINEERING_COMMAND       UMAS program download/upload/start/stop           [T0843/T0845/T0858]
  RECON_DEVICE_ID           device-identification reads from unknown hosts    [T0888]
  RECON_SCAN                burst of exception responses (FC/address scan)    [T0846]
  FLOOD                     request-rate flood                                [T0814]
  NEW_DEVICE / NEW_TALKER / NEW_FUNCTION_CODE   baseline deviations
"""
from __future__ import annotations

import logging
import time
from collections import OrderedDict, defaultdict, deque
from datetime import datetime
from typing import Callable

from alerts import AlertSink
from baseline import Baseline
from modbus import (
    ADU,
    DIAG_FORCE_LISTEN_ONLY,
    DIAG_RESTART_COMMS,
    DIAGNOSTICS_FC,
    HOLDING_READ_FCS,
    READ_FCS,
    RECON_FCS,
    REGISTER_WRITE_FCS,
    UMAS_DANGEROUS,
    UMAS_FC,
    WRITE_FCS,
    FlowTable,
    Request,
    decode_registers,
    fc_name,
    parse_request,
)
from site_config import SiteConfig

log = logging.getLogger("ics.engine")

MAX_PENDING = 10_000
HOUSEKEEPING_SECONDS = 30.0
RANGE_ALERT_COOLDOWN = 60.0
RECON_ALERT_COOLDOWN = 60.0


class Detector:
    def __init__(
        self,
        cfg: SiteConfig,
        sink: AlertSink,
        baseline: Baseline | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        wallclock: Callable[[], datetime] = datetime.now,
    ):
        self.cfg = cfg
        self.sink = sink
        self.baseline = baseline
        self._clock = clock
        self._wallclock = wallclock
        self.flows = FlowTable()
        # (client, cport, server, sport, transaction id) -> (fc, read_start, read_count)
        self._pending: OrderedDict[tuple, tuple[int, int | None, int | None]] = OrderedDict()
        self._requests: defaultdict[str, deque[float]] = defaultdict(deque)
        self._exceptions: defaultdict[str, deque[float]] = defaultdict(deque)
        self._cooldowns: dict[tuple, float] = {}
        self._last_housekeeping = clock()

    # ------------------------------------------------------------------ input
    def process_segment(
        self, src: str, sport: int, dst: str, dport: int,
        seq: int | None, payload: bytes, now: float | None = None,
    ) -> None:
        now = self._clock() if now is None else now
        port = self.cfg.modbus_port
        if dport == port:
            handler = self._on_request
        elif sport == port:
            handler = self._on_response
        else:
            return
        for adu in self.flows.feed((src, sport, dst, dport), seq, payload, now):
            handler(src, sport, dst, dport, adu, now)
        if now - self._last_housekeeping >= HOUSEKEEPING_SECONDS:
            self.tick(now)

    def tick(self, now: float | None = None) -> None:
        """Periodic maintenance: prune state, finish baseline learning."""
        now = self._clock() if now is None else now
        self._last_housekeeping = now
        self.flows.prune(now)
        horizon = max(self.cfg.flood_window_seconds, self.cfg.exception_window_seconds)
        for table in (self._requests, self._exceptions):
            for key in [k for k, q in table.items() if not q or q[-1] < now - horizon]:
                del table[key]
        stale = now - 3600
        self._cooldowns = {k: t for k, t in self._cooldowns.items() if t >= stale}
        if self.baseline is not None and self.baseline.maybe_finish_learning():
            self._alert("BASELINE_LEARNED", "INFO", "-", "-",
                        f"Baseline learning finished: {len(self.baseline.devices)} devices, "
                        f"{len(self.baseline.talkers)} conversations. Now enforcing.", asset="sensor")

    # --------------------------------------------------------------- helpers
    def _alert(self, kind, severity, src, dst, details, *, technique=None, asset=None, **extra):
        return self.sink.emit(
            kind, severity, src, dst, details, technique=technique,
            asset=asset or self.cfg.asset_name(dst), extra=extra or None,
        )

    def _cooldown_ok(self, key: tuple, seconds: float, now: float) -> bool:
        last = self._cooldowns.get(key)
        if last is not None and now - last < seconds:
            return False
        self._cooldowns[key] = now
        return True

    @staticmethod
    def _rate(table: defaultdict, key: str, window: float, now: float) -> int:
        q = table[key]
        q.append(now)
        cutoff = now - window
        while q and q[0] < cutoff:
            q.popleft()
        return len(q)

    def _remember(self, key: tuple, value: tuple) -> None:
        self._pending[key] = value
        if len(self._pending) > MAX_PENDING:
            self._pending.popitem(last=False)

    # -------------------------------------------------------------- requests
    def _on_request(self, src, sport, dst, dport, adu: ADU, now: float) -> None:
        fc = adu.function_code & 0x7F
        req = parse_request(fc, adu.body)
        authorized = src in self.cfg.authorized_writers

        self._check_flood(src, dst, now)

        if self.baseline is not None:
            for kind, detail in self.baseline.observe(src, dst, fc):
                severity = "HIGH" if kind == "NEW_DEVICE" else "MEDIUM"
                self._alert(kind, severity, src, dst, detail, function_code=fc)

        if fc in READ_FCS or fc == 23:
            self._remember((src, sport, dst, dport, adu.transaction_id), (fc, req.read_start, req.read_count))

        if fc in WRITE_FCS:
            self._check_write(src, dst, fc, req, authorized)
        elif fc == DIAGNOSTICS_FC:
            self._check_diagnostics(src, dst, req, authorized)
        elif fc == UMAS_FC:
            self._check_engineering(src, dst, req, authorized)
        elif fc in RECON_FCS and not authorized:
            known = self.baseline is not None and self.baseline.knows(src, dst, fc)
            if not known and self._cooldown_ok(("recon_id", src, dst), RECON_ALERT_COOLDOWN, now):
                self._alert("RECON_DEVICE_ID", "MEDIUM", src, dst,
                            f"{fc_name(fc)} (FC{fc}) from non-engineering host {src}: "
                            "device fingerprinting", technique="T0888", function_code=fc)

    def _check_flood(self, src: str, dst: str, now: float) -> None:
        count = self._rate(self._requests, src, self.cfg.flood_window_seconds, now)
        if count >= self.cfg.flood_threshold and self._cooldown_ok(
            ("flood", src), self.cfg.flood_cooldown_seconds, now
        ):
            self._alert("FLOOD", "HIGH", src, dst,
                        f"{count} Modbus requests in {self.cfg.flood_window_seconds:.1f}s "
                        f"(threshold {self.cfg.flood_threshold})",
                        technique="T0814", request_count=count)

    def _check_write(self, src, dst, fc, req: Request, authorized: bool) -> None:
        values = list(req.write_values)
        target = f"HR{req.write_start}" if req.write_start is not None else "?"
        if not authorized:
            shown = values[:16] + (["..."] if len(values) > 16 else [])
            self._alert("UNAUTHORIZED_WRITE", "HIGH", src, dst,
                        f"Modbus {fc_name(fc)} (FC{fc}) from non-authorized host {src} "
                        f"to {target} values={shown} "
                        f"(authorized writers={sorted(self.cfg.authorized_writers)})",
                        technique="T0855", function_code=fc,
                        register=req.write_start, values=values[:125])
        if fc in REGISTER_WRITE_FCS and req.write_start is not None:
            for offset, value in enumerate(values):
                addr = req.write_start + offset
                rng = self.cfg.range_for(dst, addr)
                if rng and not rng.min <= value <= rng.max:
                    self._alert("OUT_OF_RANGE", "HIGH", src, dst,
                                f"Write sets {rng.name} (HR{addr}) to {value}{rng.unit}, "
                                f"outside safe range {rng.min}-{rng.max}",
                                technique="T0836", function_code=fc, register=addr, value=value)

    def _check_diagnostics(self, src, dst, req: Request, authorized: bool) -> None:
        sub = req.subfunction
        if sub == DIAG_RESTART_COMMS:
            self._alert("DEVICE_RESTART", "CRITICAL", src, dst,
                        f"Modbus diagnostics 'Restart Communications' (FC8/0x0001) from {src}; "
                        "the device will restart its communications stack",
                        technique="T0816", function_code=8, subfunction=sub)
        elif sub == DIAG_FORCE_LISTEN_ONLY:
            self._alert("FORCE_LISTEN_ONLY", "CRITICAL", src, dst,
                        f"Modbus diagnostics 'Force Listen Only Mode' (FC8/0x0004) from {src}; "
                        "the device stops answering until restarted",
                        technique="T0814", function_code=8, subfunction=sub)
        elif not authorized:
            self._alert("DIAGNOSTICS", "MEDIUM", src, dst,
                        f"Modbus diagnostics (FC8, sub-function {sub}) from non-engineering host {src}",
                        technique="T0888", function_code=8, subfunction=sub)

    def _check_engineering(self, src, dst, req: Request, authorized: bool) -> None:
        sub = req.subfunction
        dangerous = UMAS_DANGEROUS.get(sub) if sub is not None else None
        if dangerous is None:
            if not authorized:
                self._alert("ENGINEERING_COMMAND", "MEDIUM", src, dst,
                            f"Schneider UMAS session (FC90, code 0x{(sub or 0):02x}) from "
                            f"non-engineering host {src}", technique="T0888",
                            function_code=90, subfunction=sub)
            return
        action, technique = dangerous
        if not authorized:
            self._alert("ENGINEERING_COMMAND", "CRITICAL", src, dst,
                        f"UMAS '{action}' (FC90/0x{sub:02x}) from NON-engineering host {src}",
                        technique=technique, function_code=90, subfunction=sub)
        elif self.cfg.maintenance_windows and not self.cfg.in_maintenance(self._wallclock()):
            self._alert("ENGINEERING_COMMAND", "HIGH", src, dst,
                        f"UMAS '{action}' (FC90/0x{sub:02x}) from engineering host {src} "
                        "OUTSIDE the maintenance window",
                        technique=technique, function_code=90, subfunction=sub)

    # ------------------------------------------------------------- responses
    def _on_response(self, src, sport, dst, dport, adu: ADU, now: float) -> None:
        # src = server (PLC), dst = client
        pending = self._pending.pop((dst, dport, src, sport, adu.transaction_id), None)
        if adu.is_exception:
            self._check_exceptions(client=dst, server=src, adu=adu, now=now)
            return
        if pending is None:
            return
        req_fc, start, _count = pending
        if req_fc not in HOLDING_READ_FCS or start is None or not adu.body:
            return
        values = decode_registers(adu.body[1:1 + adu.body[0]])
        for offset, value in enumerate(values):
            addr = start + offset
            rng = self.cfg.range_for(src, addr)
            if rng and not rng.min <= value <= rng.max and self._cooldown_ok(
                ("range", src, addr), RANGE_ALERT_COOLDOWN, now
            ):
                self._alert("PROCESS_VALUE_OUT_OF_RANGE", "MEDIUM", src, dst,
                            f"{self.cfg.asset_name(src)} reports {rng.name} (HR{addr})={value}{rng.unit}, "
                            f"outside safe range {rng.min}-{rng.max}: manipulated value or real "
                            "process excursion", asset=self.cfg.asset_name(src),
                            function_code=req_fc, register=addr, value=value)

    def _check_exceptions(self, client: str, server: str, adu: ADU, now: float) -> None:
        count = self._rate(self._exceptions, client, self.cfg.exception_window_seconds, now)
        if count >= self.cfg.exception_threshold and self._cooldown_ok(
            ("recon_scan", client), RECON_ALERT_COOLDOWN, now
        ):
            code = adu.body[0] if adu.body else None
            self._alert("RECON_SCAN", "MEDIUM", client, server,
                        f"{client} received {count} Modbus exception responses in "
                        f"{self.cfg.exception_window_seconds:.0f}s (last: {fc_name(adu.function_code)}, "
                        f"exception code {code}): consistent with function-code/address scanning",
                        technique="T0846", asset=self.cfg.asset_name(server), exception_count=count)
