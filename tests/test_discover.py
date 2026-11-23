"""Device discovery: finding every device, identifying services, network detection."""
import ipaddress
import socket
import socketserver
import threading

import pytest

from scanner import discover
from scanner.localnet import local_networks
from shared.scope import Scope


def fake_probe(responses):
    calls = []

    def probe(ip, port, timeout, interrogate=True):
        calls.append(port)
        return responses.get(port, "silent"), {}
    return probe, calls


def test_firewalled_device_stops_after_filtered_after(monkeypatch):
    probe, calls = fake_probe({})
    monkeypatch.setattr(discover, "_probe", probe)
    host = discover.scan_host("10.0.0.9", discover.PROFILES["standard"], 1.0)
    assert host.open_ports == {} and not host.answered
    assert len(calls) == discover.FILTERED_AFTER


def test_answering_device_gets_every_port(monkeypatch):
    probe, calls = fake_probe({80: "closed", 2404: "open"})
    monkeypatch.setattr(discover, "_probe", probe)
    host = discover.scan_host("10.0.0.9", discover.PROFILES["standard"], 1.0)
    assert len(calls) == len(discover.PROFILES["standard"])
    assert host.open_ports == {2404: "IEC 60870-5-104"} and host.answered


def test_thorough_never_skips(monkeypatch):
    probe, calls = fake_probe({})
    monkeypatch.setattr(discover, "_probe", probe)
    discover.scan_host("10.0.0.9", discover.PROFILES["thorough"], 1.0, skip_after=0)
    assert len(calls) == len(discover.PROFILES["thorough"])


def test_profiles():
    standard, thorough = discover.PROFILES["standard"], discover.PROFILES["thorough"]
    assert standard[0] == 502 and len(standard) == len(set(standard))
    assert set(discover.ICS_PORTS) <= set(standard) <= set(thorough)
    assert 40 <= len(standard) <= 60 and len(thorough) >= 100


def test_real_probe_states():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        assert discover._probe("127.0.0.1", port, 1.0)[0] == "open"
    assert discover._probe("127.0.0.1", port, 1.0)[0] == "closed"  # listener gone -> refused


class _Server:
    """Tiny local server that sends a fixed greeting / HTTP response."""

    def __init__(self, reply: bytes, wait_for_request: bool):
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                if wait_for_request:
                    self.request.recv(1024)
                self.request.sendall(reply)

        self.server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        outer.server = self.server

    def connect(self):
        return socket.create_connection(("127.0.0.1", self.port), timeout=2)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def test_ssh_banner_identified():
    srv = _Server(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n", wait_for_request=False)
    try:
        with srv.connect() as sock:
            info = discover._interrogate(sock, "127.0.0.1", 22, 2.0)
    finally:
        srv.close()
    assert info["product"] == "OpenSSH" and info["version"] == "8.9p1"
    assert info["cpes"] == ["cpe:2.3:a:openbsd:openssh:8.9p1"]


def test_http_server_header_identified():
    srv = _Server(b"HTTP/1.0 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n", wait_for_request=True)
    try:
        with srv.connect() as sock:
            info = discover._interrogate(sock, "127.0.0.1", 80, 2.0)
    finally:
        srv.close()
    assert info["product"] == "Apache HTTP Server" and info["version"] == "2.4.49"
    assert info["http"]["status"].startswith("HTTP/1.0 200")


def test_arp_table_parsing(tmp_path):
    path = tmp_path / "arp"
    path.write_text(
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "172.28.0.10      0x1         0x2         02:42:ac:1c:00:0a     *        eth0\n"
        "172.28.0.99      0x1         0x0         00:00:00:00:00:00     *        eth0\n"
        "172.28.0.40      0x1         0x6         02:42:AC:1C:00:28     *        eth0\n")
    assert discover.arp_table(str(path)) == {"172.28.0.10": "02:42:ac:1c:00:0a",
                                             "172.28.0.40": "02:42:ac:1c:00:28"}
    assert discover.arp_table(str(tmp_path / "missing")) == {}


def test_discover_finds_devices_by_ping_tcp_and_arp(monkeypatch, caplog):
    alive = {"10.0.0.1": ["tcp"], "10.0.0.3": ["ping"]}
    monkeypatch.setattr(discover, "check_alive", lambda ip, t, ports: alive.get(ip, []))
    monkeypatch.setattr(discover, "arp_table", lambda: {"10.0.0.5": "00:0c:29:aa:bb:cc", "192.168.9.9": "x"})
    monkeypatch.setattr(discover, "reverse_dns", lambda ips: {"10.0.0.1": "plc-1.plant.local"})
    scanned = []

    def fake_scan(ip, ports, timeout, skip_after):
        scanned.append(ip)
        host = discover.Host(ip=ip)
        if ip == "10.0.0.1":
            host.open_ports = {80: "HTTP"}
            host.answered = True
        return host

    monkeypatch.setattr(discover, "scan_host", fake_scan)
    caplog.set_level("INFO", logger="scanner.discover")
    hosts = discover.discover(Scope.parse("10.0.0.0/29"), probe_modbus_devices=False)

    assert [h.ip for h in hosts] == ["10.0.0.1", "10.0.0.3", "10.0.0.5"]  # out-of-scope ARP entry ignored
    assert sorted(scanned) == ["10.0.0.1", "10.0.0.3", "10.0.0.5"]       # only live devices examined
    by_ip = {h.ip: h for h in hosts}
    assert by_ip["10.0.0.5"].found_by == ["arp"] and by_ip["10.0.0.5"].mac == "00:0c:29:aa:bb:cc"
    assert by_ip["10.0.0.1"].hostname == "plc-1.plant.local"
    assert "Stage: Finding devices" in caplog.text and "Stage: Checking services" in caplog.text
    assert "Progress: 6/6" in caplog.text


def test_probe_silent_examines_every_address(monkeypatch):
    def must_not_run(*a):
        raise AssertionError("phase 1 should be skipped")

    monkeypatch.setattr(discover, "check_alive", must_not_run)
    monkeypatch.setattr(discover, "arp_table", lambda: {})
    monkeypatch.setattr(discover, "reverse_dns", lambda ips: {})
    scanned = []

    def fake_scan(ip, ports, timeout, skip_after):
        scanned.append((ip, skip_after))
        return discover.Host(ip=ip, answered=(ip == "10.0.0.2"))

    monkeypatch.setattr(discover, "scan_host", fake_scan)
    hosts = discover.discover(Scope.parse("10.0.0.0/30"), probe_modbus_devices=False, skip_silent=False)
    assert sorted(ip for ip, _ in scanned) == ["10.0.0.1", "10.0.0.2"]
    assert all(skip == 0 for _, skip in scanned)
    assert [h.ip for h in hosts] == ["10.0.0.2"]  # nothing answered at .1


def test_invalid_profile():
    with pytest.raises(ValueError):
        discover.discover(Scope.parse("10.0.0.1"), profile="everything")


def test_ping_never_raises():
    assert discover.ping("127.0.0.1", 1.0) in (True, False, None)


def test_local_networks_are_real_interfaces():
    for net in local_networks():
        assert isinstance(net, ipaddress.IPv4Network)
        assert not net.network_address.is_loopback
