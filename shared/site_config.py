"""
Site configuration for real deployments (TOML), with Docker-lab defaults.

Load order:
  1. ICS_SITE_CONFIG=/etc/ics/site.toml (or an explicit path)  -> real site
  2. otherwise the lab defaults from ics_config.py              -> Docker lab
  3. environment overrides on top (secrets such as the webhook URL belong
     in the environment, not in the config file)

See config/site.example.toml for every option.
"""
from __future__ import annotations

import ipaddress
import os
import tomllib
from dataclasses import dataclass, field
from datetime import datetime, time
from typing import Mapping

try:  # package import (scanner, tests run from repo root)
    from . import ics_config as lab
    from .notify import SEVERITY_RANK, WEBHOOK_FORMATS, NotifyConfig
except ImportError:  # flat import (containers put shared/ on PYTHONPATH)
    import ics_config as lab
    from notify import SEVERITY_RANK, WEBHOOK_FORMATS, NotifyConfig

MODES = ("learn", "enforce", "off")
DAYS = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}


class ConfigError(ValueError):
    """Invalid site configuration."""


@dataclass(frozen=True)
class RegisterRange:
    address: int
    name: str
    min: int
    max: int
    unit: str = ""
    device: str | None = None  # None = applies to every device


@dataclass(frozen=True)
class MaintenanceWindow:
    days: frozenset[int]
    start: time
    end: time

    def contains(self, dt: datetime) -> bool:
        t, weekday = dt.time(), dt.weekday()
        if self.start <= self.end:
            return weekday in self.days and self.start <= t < self.end
        # Overnight window (e.g. 22:00-04:00): belongs to the day it starts on.
        if t >= self.start:
            return weekday in self.days
        return (weekday - 1) % 7 in self.days and t < self.end


@dataclass
class SiteConfig:
    name: str = "ics-site"
    iface: str = "eth0"
    modbus_port: int = 502
    authorized_writers: frozenset[str] = frozenset()
    assets: dict[str, str] = field(default_factory=dict)
    ranges: list[RegisterRange] = field(default_factory=list)
    mode: str = "learn"
    learn_seconds: float = 86400.0
    baseline_path: str = "/var/log/ics/baseline.json"
    flood_window_seconds: float = 2.0
    flood_threshold: int = 15
    flood_cooldown_seconds: float = 5.0
    exception_threshold: int = 10
    exception_window_seconds: float = 60.0
    maintenance_windows: list[MaintenanceWindow] = field(default_factory=list)
    alert_log_path: str = "/var/log/ics/alerts.jsonl"
    notify: NotifyConfig = field(default_factory=NotifyConfig)

    def asset_name(self, ip: str) -> str:
        return self.assets.get(ip, ip)

    def range_for(self, device: str, address: int) -> RegisterRange | None:
        generic = None
        for rng in self.ranges:
            if rng.address != address:
                continue
            if rng.device == device:
                return rng
            if rng.device is None and generic is None:
                generic = rng
        return generic

    def in_maintenance(self, dt: datetime) -> bool:
        return any(window.contains(dt) for window in self.maintenance_windows)


def lab_defaults() -> SiteConfig:
    """Settings for the Docker Compose simulation (172.28.0.0/24)."""
    return SiteConfig(
        name="ics-lab (docker simulation)",
        authorized_writers=frozenset(lab.AUTHORIZED_CLIENT_IPS),
        assets={lab.PLC_IP: "plc", lab.HMI_IP: "hmi"},
        ranges=[
            RegisterRange(address=addr, name=spec["name"], min=spec["min"],
                          max=spec["max"], unit=spec["unit"])
            for addr, spec in lab.REGISTERS.items()
        ],
        mode="learn",
        learn_seconds=60.0,  # the lab HMI establishes "normal" within a minute
        flood_window_seconds=lab.FLOOD_WINDOW_SECONDS,
        flood_threshold=lab.FLOOD_REQUEST_THRESHOLD,
        alert_log_path=lab.ALERT_LOG_PATH,
    )


def _ip(value: str, where: str) -> str:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError as exc:
        raise ConfigError(f"{where}: {value!r} is not an IP address") from exc


def _hhmm(value: str, where: str) -> time:
    try:
        hours, minutes = str(value).split(":")
        return time(int(hours), int(minutes))
    except (ValueError, TypeError) as exc:
        raise ConfigError(f"{where}: expected HH:MM, got {value!r}") from exc


def _mode(value: str) -> str:
    mode = str(value).lower()
    if mode not in MODES:
        raise ConfigError(f"detection.mode must be one of {MODES}, got {value!r}")
    return mode


def _severity(value: str) -> str:
    sev = str(value).upper()
    if sev not in SEVERITY_RANK:
        raise ConfigError(f"notify.min_severity must be one of {list(SEVERITY_RANK)}")
    return sev


def parse(data: Mapping) -> SiteConfig:
    cfg = SiteConfig()
    cfg.name = data.get("site", {}).get("name", cfg.name)

    net = data.get("network", {})
    cfg.iface = net.get("interface", cfg.iface)
    cfg.modbus_port = int(net.get("modbus_port", cfg.modbus_port))

    writers = data.get("clients", {}).get("authorized_writers", [])
    cfg.authorized_writers = frozenset(_ip(w, "clients.authorized_writers") for w in writers)

    for i, asset in enumerate(data.get("assets", [])):
        ip = _ip(asset.get("ip", ""), f"assets[{i}].ip")
        cfg.assets[ip] = asset.get("name", ip)

    det = data.get("detection", {})
    cfg.mode = _mode(det.get("mode", cfg.mode))
    cfg.learn_seconds = float(det.get("learn_seconds", cfg.learn_seconds))
    cfg.baseline_path = det.get("baseline_path", cfg.baseline_path)
    cfg.alert_log_path = det.get("alert_log_path", cfg.alert_log_path)
    cfg.flood_window_seconds = float(det.get("flood_window_seconds", cfg.flood_window_seconds))
    cfg.flood_threshold = int(det.get("flood_threshold", cfg.flood_threshold))
    cfg.flood_cooldown_seconds = float(det.get("flood_cooldown_seconds", cfg.flood_cooldown_seconds))
    cfg.exception_threshold = int(det.get("exception_threshold", cfg.exception_threshold))
    cfg.exception_window_seconds = float(det.get("exception_window_seconds", cfg.exception_window_seconds))
    for i, win in enumerate(det.get("maintenance_windows", [])):
        where = f"detection.maintenance_windows[{i}]"
        try:
            days = frozenset(DAYS[str(d).lower()[:3]] for d in win.get("days", []))
        except KeyError as exc:
            raise ConfigError(f"{where}.days: unknown day {exc}") from exc
        if not days:
            raise ConfigError(f"{where}.days must list at least one day")
        cfg.maintenance_windows.append(MaintenanceWindow(
            days=days,
            start=_hhmm(win.get("start"), f"{where}.start"),
            end=_hhmm(win.get("end"), f"{where}.end"),
        ))

    for i, rng in enumerate(data.get("registers", {}).get("ranges", [])):
        where = f"registers.ranges[{i}]"
        try:
            lo, hi = int(rng["min"]), int(rng["max"])
            address = int(rng["address"])
        except (KeyError, ValueError, TypeError) as exc:
            raise ConfigError(f"{where}: needs integer address, min and max") from exc
        if lo > hi:
            raise ConfigError(f"{where}: min > max")
        device = rng.get("device")
        cfg.ranges.append(RegisterRange(
            address=address, name=rng.get("name", f"hr{address}"), min=lo, max=hi,
            unit=rng.get("unit", ""), device=_ip(device, f"{where}.device") if device else None,
        ))

    n = data.get("notify", {})
    fmt = n.get("webhook_format", "slack")
    if fmt not in WEBHOOK_FORMATS:
        raise ConfigError(f"notify.webhook_format must be one of {WEBHOOK_FORMATS}")
    cfg.notify = NotifyConfig(
        min_severity=_severity(n.get("min_severity", "HIGH")),
        dedupe_seconds=float(n.get("dedupe_seconds", 300)),
        webhook_url=n.get("webhook_url", ""),
        webhook_format=fmt,
        syslog_host=n.get("syslog_host", ""),
        syslog_port=int(n.get("syslog_port", 514)),
    )
    return cfg


def apply_env(cfg: SiteConfig, env: Mapping[str, str]) -> SiteConfig:
    if env.get("DETECTOR_IFACE"):
        cfg.iface = env["DETECTOR_IFACE"]
    if env.get("DETECTOR_AUTHORIZED_IPS", "").strip():
        cfg.authorized_writers = frozenset(
            _ip(x, "DETECTOR_AUTHORIZED_IPS")
            for x in env["DETECTOR_AUTHORIZED_IPS"].replace(",", " ").split()
        )
    if env.get("DETECTOR_MODE"):
        cfg.mode = _mode(env["DETECTOR_MODE"])
    if env.get("DETECTOR_LEARN_SECONDS"):
        cfg.learn_seconds = float(env["DETECTOR_LEARN_SECONDS"])
    if env.get("ICS_WEBHOOK_URL"):
        cfg.notify.webhook_url = env["ICS_WEBHOOK_URL"]
    if env.get("ICS_WEBHOOK_FORMAT"):
        cfg.notify.webhook_format = env["ICS_WEBHOOK_FORMAT"]
    if env.get("ICS_NOTIFY_MIN_SEVERITY"):
        cfg.notify.min_severity = _severity(env["ICS_NOTIFY_MIN_SEVERITY"])
    if env.get("ICS_SYSLOG_HOST"):
        cfg.notify.syslog_host = env["ICS_SYSLOG_HOST"]
    if env.get("ICS_SYSLOG_PORT"):
        cfg.notify.syslog_port = int(env["ICS_SYSLOG_PORT"])
    return cfg


def load(path: str | None = None, env: Mapping[str, str] | None = None) -> SiteConfig:
    env = os.environ if env is None else env
    path = path or env.get("ICS_SITE_CONFIG")
    if path:
        with open(path, "rb") as handle:
            cfg = parse(tomllib.load(handle))
    else:
        cfg = lab_defaults()
    return apply_env(cfg, env)
