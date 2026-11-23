"""
Communication baseline: learn who talks Modbus to whom, then alert on anything new.

OT traffic is highly repetitive - the same HMI polls the same PLCs with the
same function codes all day - so "never seen before" is one of the strongest
intrusion signals available on an industrial network.

The baseline file only ever contains what was observed while learning (the
approved normal). Things flagged in enforce mode are remembered in memory so
they alert once, but are never silently added to the approved baseline.
To accept a new device permanently, re-run learning or edit baseline.json.
"""
from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone
from typing import Callable

log = logging.getLogger("ics.baseline")

MODES = ("learn", "enforce", "off")
_ALERTED_LIMIT = 100_000


class Baseline:
    def __init__(
        self,
        path: str,
        mode: str = "learn",
        learn_seconds: float = 3600.0,
        *,
        clock: Callable[[], float] = time.monotonic,
    ):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.path = path
        self.learn_seconds = learn_seconds
        self._clock = clock
        self.devices: set[str] = set()
        self.talkers: set[str] = set()
        self.functions: set[str] = set()
        self._alerted: set[str] = set()

        loaded = self.load() if mode != "off" else False
        if mode == "enforce" and not loaded:
            log.warning("No baseline at %s - learning for %.0fs before enforcing", path, learn_seconds)
            mode = "learn"
        elif mode == "learn" and loaded:
            # Learning already finished once. Re-learning on every restart would
            # silently absorb whatever traffic happens during that window
            # (including an attacker's) into "normal". Re-learn only on purpose.
            log.info("Existing baseline at %s - enforcing. Delete the file to re-learn.", path)
            mode = "enforce"
        self.mode = mode
        self._learn_started = clock()

    @staticmethod
    def _talker(src: str, dst: str) -> str:
        return f"{src}>{dst}"

    def load(self) -> bool:
        try:
            with open(self.path, encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            return False
        except (OSError, json.JSONDecodeError) as exc:
            log.error("Cannot read baseline %s: %s", self.path, exc)
            return False
        self.devices = set(data.get("devices", []))
        self.talkers = set(data.get("talkers", []))
        self.functions = set(data.get("functions", []))
        log.info("Loaded baseline: %d devices, %d conversations, %d function uses",
                 len(self.devices), len(self.talkers), len(self.functions))
        return True

    def save(self) -> None:
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        tmp = f"{self.path}.tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump({
                "version": 1,
                "saved": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "devices": sorted(self.devices),
                "talkers": sorted(self.talkers),
                "functions": sorted(self.functions),
            }, handle, indent=2)
        os.replace(tmp, self.path)

    def maybe_finish_learning(self) -> bool:
        """Switch learn -> enforce once the learning period is over."""
        if self.mode == "learn" and self._clock() - self._learn_started >= self.learn_seconds:
            self.mode = "enforce"
            self.save()
            log.info("Baseline learning complete (%d devices, %d conversations); now enforcing",
                     len(self.devices), len(self.talkers))
            return True
        return False

    def knows(self, src: str, dst: str, fc: int) -> bool:
        return f"{self._talker(src, dst)}:{fc & 0x7F}" in self.functions

    def observe(self, src: str, dst: str, fc: int) -> list[tuple[str, str]]:
        """Record (learn) or check (enforce) one request. Returns novelty events."""
        if self.mode == "off":
            return []
        talker = self._talker(src, dst)
        function = f"{talker}:{fc & 0x7F}"
        if self.mode == "learn":
            self.devices.update((src, dst))
            self.talkers.add(talker)
            self.functions.add(function)
            return []

        if src not in self.devices:
            key, event = f"dev:{src}", ("NEW_DEVICE", f"{src} has never been seen speaking Modbus on this segment")
        elif talker not in self.talkers:
            key, event = f"talk:{talker}", ("NEW_TALKER", f"{src} -> {dst} is a new Modbus conversation")
        elif function not in self.functions:
            key, event = f"fc:{function}", ("NEW_FUNCTION_CODE", f"{src} -> {dst} used function code {fc & 0x7F} for the first time")
        else:
            return []
        if key in self._alerted:
            return []
        if len(self._alerted) >= _ALERTED_LIMIT:
            self._alerted.clear()
        self._alerted.add(key)
        return [event]
