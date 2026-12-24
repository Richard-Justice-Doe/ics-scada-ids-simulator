"""Custom searches (servers only, access points only, ...) and the live scan view."""
import json
import sys
from pathlib import Path

import pytest

from scanner import live as live_mod
from scanner.discover import PROFILES, Host
from scanner.live import LiveBoard
from scanner.targets import TARGETS, match, options, ports_for

ROOT = Path(__file__).resolve().parent.parent


def ev(ports=(), vendor=None, title=None, role=None, hostname=None, product=None):
    services = {}
    if title or product:
        services[80] = {"title": title, "product": product}
    return {"ports": set(ports), "services": services, "banners": {}, "vendor": vendor,
            "hostname": hostname, "netbios_name": None, "mdns_name": None, "role": role}


@pytest.mark.parametrize("target,evidence,expected", [
    ("servers", ev([22, 3306]), True),                       # database
    ("servers", ev([389, 445, 88]), True),                   # domain controller
    ("servers", ev([22, 443]), True),                        # ssh + web
    ("servers", ev([135, 445, 3389]), False),                # an ordinary Windows PC
    ("servers", ev([9100, 80]), False),                      # printer
    ("servers", ev([502, 80]), False),                       # PLC
    ("servers", ev([22, 443], vendor="Ubiquiti Inc"), False),  # AP with ssh + web
    ("access_points", ev([22, 443], vendor="Ubiquiti Inc"), True),
    ("access_points", ev([443], title="Aruba Instant On"), True),
    ("access_points", ev([443, 8080], title="Omada Controller"), True),
    ("access_points", ev([80, 9100], title="Wireless LaserJet"), False),  # wireless printer
    ("access_points", ev([22, 443]), False),                 # no evidence: not claimed
    ("network", ev([80], role="gateway"), True),
    ("network", ev([8291]), True),                           # MikroTik winbox
    ("network", ev([443], title="FortiGate"), True),
    ("network", ev([443], vendor="Ubiquiti Inc"), False),    # Wi-Fi gear has its own search
    ("controllers", ev([502]), True),
    ("controllers", ev([80], vendor="Siemens AG"), True),
    ("controllers", ev([22, 3306]), False),
    ("cameras", ev([554, 80]), True),
    ("cameras", ev([80], vendor="Hangzhou Hikvision Digital Technology"), True),
    ("printers", ev([9100]), True),
    ("printers", ev([80], vendor="Brother Industries"), True),
    ("workstations", ev([135, 445, 3389]), True),
    ("workstations", ev([22, 3306]), False),
    ("workstations", ev([], hostname="eng-laptop-04"), True),
])
def test_match(target, evidence, expected):
    assert bool(match(target, evidence)) is expected


def test_every_device_matches_all():
    assert match("all", ev())


def test_unknown_target_raises():
    with pytest.raises(ValueError):
        match("toasters", ev([80]))


def test_ports_for_profiles():
    std = PROFILES["standard"]
    assert ports_for("all", std, "standard") == std
    assert ports_for("access_points", std, "standard") == TARGETS["access_points"]["ports"]
    thorough = ports_for("servers", PROFILES["thorough"], "thorough")
    assert set(TARGETS["servers"]["ports"]) <= set(thorough) and set(PROFILES["thorough"]) <= set(thorough)
    assert len(thorough) == len(set(thorough))
    assert ports_for("servers", PROFILES["all"], "all") == PROFILES["all"]


def test_options_cover_every_target():
    assert [o["value"] for o in options()] == list(TARGETS)
    assert all(o["label"] and o["help"] for o in options())


def test_live_board_snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr(live_mod, "FLUSH_SECONDS", 0.05)
    path = tmp_path / "live.json"
    board = LiveBoard(path, target="servers", oui={"001BCC": "Acme Servers"})
    board.found("10.0.0.20", "00:1b:cc:00:00:01")
    board.found("10.0.0.3")
    board.checking(["10.0.0.20", "10.0.0.3"])
    board.port("10.0.0.20", 3306, "mysql")
    snap = board.snapshot()
    assert [d["ip"] for d in snap["devices"]] == ["10.0.0.3", "10.0.0.20"]  # numeric order
    d = snap["devices"][1]
    assert d["vendor"] == "Acme Servers" and d["state"] == "checking" and d["match"] is None
    assert d["ports"] == [{"port": 3306, "service": "mysql"}] and "database" in d["type"]

    host = Host(ip="10.0.0.20", open_ports={22: "ssh", 3306: "mysql"}, mac="00:1b:cc:00:00:01",
                hostname="db01")
    board.host(host)
    board.remove("10.0.0.3")
    board.close()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["target"] == "servers" and len(data["devices"]) == 1
    d = data["devices"][0]
    assert d["state"] == "done" and d["name"] == "db01" and "3306" in d["match"]


def test_console_passes_target_and_reports_live(tmp_path, monkeypatch):
    import scan_runner
    from scan_runner import ScanError, ScanManager

    seen = {}
    real_popen = scan_runner.subprocess.Popen

    def fake_popen(cmd, **kw):  # writes a live snapshot like the scanner does, then waits
        seen["cmd"] = cmd
        live = cmd[cmd.index("--live-json") + 1]
        script = (f"import json, time; open({live!r}, 'w').write(json.dumps({{'target': 'servers', "
                  f"'devices': [{{'ip': '127.0.0.1', 'ports': [], 'match': None, 'state': 'found'}}]}})); "
                  f"time.sleep(30)")
        return real_popen([sys.executable, "-c", script], **kw)

    monkeypatch.setattr(scan_runner.subprocess, "Popen", fake_popen)
    m = ScanManager(str(tmp_path / "scans"), "127.0.0.0/8", scanner_home=str(ROOT), detect=lambda: [])
    assert any(t["value"] == "access_points" for t in m.config()["targets"])
    with pytest.raises(ScanError, match="what to look for"):
        m.start(scope_text="127.0.0.1", ticket="T-1", authorized=True, operator="a", target="toasters")

    meta = m.start(scope_text="127.0.0.1", ticket="T-1", authorized=True, operator="a", target="servers")
    try:
        cmd = seen["cmd"]
        assert cmd[cmd.index("--target") + 1] == "servers"
        assert meta["target"] == "servers" and meta["target_label"] == "Servers"
        import time
        deadline = time.time() + 15
        status = m.status()
        while not status.get("live") and time.time() < deadline:
            time.sleep(0.2)
            status = m.status()
        assert status["live"]["devices"][0]["ip"] == "127.0.0.1"
    finally:
        m.cancel()
    assert m.live("../etc") is None
