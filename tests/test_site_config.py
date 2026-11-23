"""Site configuration parsing (shared/site_config.py)."""
from datetime import datetime, time
from pathlib import Path

import pytest

import site_config
from site_config import ConfigError, MaintenanceWindow

EXAMPLE = Path(__file__).resolve().parent.parent / "config" / "site.example.toml"


def test_example_config_parses():
    cfg = site_config.load(str(EXAMPLE), env={})
    assert cfg.iface == "eth1"
    assert cfg.authorized_writers == {"10.20.30.5", "10.20.30.6"}
    assert cfg.asset_name("10.20.30.10") == "PLC-1 feeder bus"
    assert cfg.range_for("10.20.30.10", 0).max == 13800
    assert cfg.range_for("10.20.30.99", 0) is None  # device-specific ranges only
    assert cfg.mode == "learn" and cfg.learn_seconds == 604800
    assert cfg.in_maintenance(datetime(2026, 11, 28, 3, 0))      # Saturday 03:00
    assert not cfg.in_maintenance(datetime(2026, 11, 23, 3, 0))  # Monday 03:00


def test_lab_defaults_without_config():
    cfg = site_config.load(env={})
    assert "172.28.0.20" in cfg.authorized_writers
    assert cfg.range_for("172.28.0.10", 0).name == "bus_voltage_v"


def test_env_overrides():
    cfg = site_config.load(env={
        "DETECTOR_IFACE": "ens5",
        "DETECTOR_AUTHORIZED_IPS": "10.1.1.1, 10.1.1.2",
        "DETECTOR_MODE": "off",
        "ICS_WEBHOOK_URL": "https://hooks.example.invalid/abc",
        "ICS_NOTIFY_MIN_SEVERITY": "critical",
    })
    assert cfg.iface == "ens5"
    assert cfg.authorized_writers == {"10.1.1.1", "10.1.1.2"}
    assert cfg.mode == "off"
    assert cfg.notify.webhook_url.endswith("/abc")
    assert cfg.notify.min_severity == "CRITICAL"


def test_overnight_window():
    win = MaintenanceWindow(days=frozenset({4}), start=time(22), end=time(4))  # Friday night
    assert win.contains(datetime(2026, 11, 27, 23, 0))      # Fri 23:00
    assert win.contains(datetime(2026, 11, 28, 3, 59))      # Sat 03:59
    assert not win.contains(datetime(2026, 11, 28, 4, 0))   # Sat 04:00
    assert not win.contains(datetime(2026, 11, 26, 23, 0))  # Thu 23:00


@pytest.mark.parametrize("data", [
    {"detection": {"mode": "sometimes"}},
    {"clients": {"authorized_writers": ["not-an-ip"]}},
    {"registers": {"ranges": [{"address": 0, "min": 10, "max": 5}]}},
    {"detection": {"maintenance_windows": [{"days": ["funday"], "start": "01:00", "end": "02:00"}]}},
    {"notify": {"min_severity": "URGENT"}},
])
def test_invalid_config_rejected(data):
    with pytest.raises(ConfigError):
        site_config.parse(data)
