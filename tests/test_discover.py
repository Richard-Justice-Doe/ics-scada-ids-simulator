"""Device discovery: finding every device, scanning all ports, identifying services and names."""
import ipaddress
import socket
import socketserver
import struct
import threading

import pytest

from scanner import discover
from scanner.localnet import default_gateway, local_networks
from shared.scope import Scope


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ------------------------------------------------------------ connect scan
def test_connect_scan_reports_open_and_closed():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        open_port = listener.getsockname()[1]
        closed = _free_port()
        results = discover.connect_scan({"127.0.0.1": [open_port, closed]}, timeout=1.0)
    assert results == {"127.0.0.1": {open_port: "open", closed: "closed"}}


def test_connect_scan_many_ports_respects_limits():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(64)
        open_port = listener.getsockname()[1]
        ports = list(range(40000, 40400)) + [open_port]
        seen = []
        results = discover.connect_scan({"127.0.0.1": ports}, timeout=1.0, parallel=50, per_host=10,
                                        on_result=lambda ip, port, state: seen.append(port))
    assert len(results["127.0.0.1"]) == len(set(ports)) and len(seen) == len(set(ports))
    assert results["127.0.0.1"][open_port] == "open"


def test_connect_scan_timeout_is_silent():
    # TEST-NET-1 is never routed: the connect either times out or is unreachable.
    results = discover.connect_scan({"192.0.2.1": [80]}, timeout=0.3)
    assert results["192.0.2.1"][80] == "silent"


def test_profiles():
    standard, thorough, every = discover.PROFILES["standard"], discover.PROFILES["thorough"], discover.PROFILES["all"]
    assert standard[0] == 502 and len(standard) == len(set(standard))
    assert set(discover.ICS_PORTS) <= set(standard) <= set(thorough) <= set(every)
    assert 40 <= len(standard) <= 60 and len(thorough) >= 100
    assert sorted(every) == list(range(1, 65536))
    assert every[:len(thorough)] == thorough  # best-known ports first


# --------------------------------------------------------------- phase 2
def test_scan_ports_skips_rest_of_firewalled_device(monkeypatch):
    calls = []

    def fake_connect_scan(jobs, *, timeout, parallel, per_host, on_result=None, should_continue=None):
        out = {}
        for ip, ports in jobs.items():
            out[ip] = {}
            for port in ports:
                calls.append((ip, port))
                state = "open" if (ip, port) == ("10.0.0.2", 60000) else ("closed" if ip == "10.0.0.2" else "silent")
                out[ip][port] = state
                on_result(ip, port, state)
        return out

    monkeypatch.setattr(discover, "connect_scan", fake_connect_scan)
    hosts = discover.scan_ports(["10.0.0.1", "10.0.0.2"], discover.PROFILES["all"], timeout=1, parallel=10,
                                per_host=5, skip_firewalled=True)
    firewalled = [p for ip, p in calls if ip == "10.0.0.1"]
    assert len(firewalled) == len(discover.PROFILES["standard"])  # only the common ports
    assert len([1 for ip, _ in calls if ip == "10.0.0.2"]) == 65535  # answering device: every port
    assert hosts["10.0.0.2"].open_ports == {60000: discover.service_name(60000)}
    assert not hosts["10.0.0.1"].answered and hosts["10.0.0.2"].answered


def test_service_name_fallback():
    assert discover.service_name(502) == "Modbus/TCP"
    assert discover.service_name(64998) == "TCP 64998"


class _Server:
    """Tiny local server that sends a fixed greeting / HTTP response."""

    def __init__(self, reply: bytes, wait_for_request: bool):
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                if wait_for_request:
                    self.request.recv(1024)
                self.request.sendall(reply)

        self.server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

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


def test_banner_on_unusual_port_names_the_service():
    srv = _Server(b"SSH-2.0-dropbear_2019.78\r\n", wait_for_request=False)
    try:
        with srv.connect() as sock:
            info = discover._interrogate(sock, "127.0.0.1", 62222, 2.0)
    finally:
        srv.close()
    assert info["service"] == "SSH" and info["product"] == "Dropbear SSH"


def test_http_server_header_and_title_identified():
    srv = _Server(b"HTTP/1.0 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n"
                  b"<html><head><title>Line 3 HMI</title></head></html>", wait_for_request=True)
    try:
        with srv.connect() as sock:
            info = discover._interrogate(sock, "127.0.0.1", 80, 2.0)
    finally:
        srv.close()
    assert info["product"] == "Apache HTTP Server" and info["version"] == "2.4.49"
    assert info["http"]["status"].startswith("HTTP/1.0 200")
    assert info["title"] == "Line 3 HMI"


def test_real_probe_states():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        assert discover._probe("127.0.0.1", port, 1.0)[0] == "open"
    assert discover._probe("127.0.0.1", port, 1.0)[0] == "closed"  # listener gone -> refused


# ----------------------------------------------------------------- names
def test_parse_nbstat():
    names = [(b"WORKGROUP      ", 0x00, 0x8400), (b"ENG-PC-07      ", 0x00, 0x0400), (b"ENG-PC-07      ", 0x20, 0x0400)]
    body = bytes([len(names)]) + b"".join(n + bytes([s]) + struct.pack(">H", f) for n, s, f in names)
    packet = (struct.pack(">HHHHHH", 1, 0x8400, 0, 1, 0, 0) + b"\x20" + b"CK" + b"A" * 30 + b"\x00"
              + struct.pack(">HHIH", 0x21, 1, 0, len(body)) + body)
    assert discover.parse_nbstat(packet) == "ENG-PC-07"
    assert discover.parse_nbstat(b"\x00" * 5) is None


def test_parse_ptr_answer_with_compression():
    query = discover._ptr_query(7, "192.168.1.20")
    qname_end = len(query) - 4
    answer_name = b"\x07printer\x05local\x00"
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 120, len(answer_name)) + answer_name
    packet = struct.pack(">HHHHHH", 7, 0x8400, 1, 1, 0, 0) + query[12:qname_end + 4] + answer
    assert discover.parse_ptr_answer(packet) == "printer.local"
    assert discover.parse_ptr_answer(b"junk") is None


# --------------------------------------------------------------- end to end
def test_discover_combines_arp_ping_tcp_and_names(monkeypatch, caplog):
    monkeypatch.setattr(discover, "local_networks", lambda: [ipaddress.ip_network("10.0.0.0/29")])
    monkeypatch.setattr(discover, "local_addresses", lambda: {"10.0.0.6"})
    monkeypatch.setattr(discover, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(discover, "arp_sweep",
                        lambda ips, progress=None: ({"10.0.0.1": "02:42:ac:00:00:01", "10.0.0.5": "00:0c:29:aa:bb:cc",
                                                     "10.0.0.4": "00:0c:29:00:00:04"},
                                                    {"10.0.0.3"}, {"10.0.0.4", "10.0.0.5"}))
    # .5 is still there (confirmed); .4 was an old cache entry for a device that left.
    monkeypatch.setattr(discover, "verify_cached", lambda ips, since: {"10.0.0.5"} & ips)
    monkeypatch.setattr(discover, "arp_table", lambda: {"192.168.9.9": "x"})
    scanned = []

    def fake_scan_ports(ips, ports, **kw):
        scanned.extend(ips)
        hosts = {ip: discover.Host(ip=ip) for ip in ips}
        hosts["10.0.0.1"].open_ports = {80: "HTTP"}
        hosts["10.0.0.1"].answered = True
        return hosts

    monkeypatch.setattr(discover, "scan_ports", fake_scan_ports)
    monkeypatch.setattr(discover, "identify_services", lambda hosts, timeout: None)

    def fake_names(hosts):
        for h in hosts:
            h.hostname = {"10.0.0.1": "router.plant.local"}.get(h.ip)
            h.netbios_name = {"10.0.0.5": "ENG-PC-07"}.get(h.ip)

    monkeypatch.setattr(discover, "lookup_names", fake_names)
    caplog.set_level("INFO", logger="scanner.discover")
    hosts = discover.discover(Scope.parse("10.0.0.0/29"), probe_modbus_devices=False, profile="all")

    assert [h.ip for h in hosts] == ["10.0.0.1", "10.0.0.3", "10.0.0.5", "10.0.0.6"]
    # Only possible devices are examined; the departed .4 is checked but not reported.
    assert sorted(scanned) == ["10.0.0.1", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"]
    by_ip = {h.ip: h for h in hosts}
    assert by_ip["10.0.0.5"].found_by == ["arp"] and by_ip["10.0.0.5"].mac == "00:0c:29:aa:bb:cc"
    assert by_ip["10.0.0.5"].netbios_name == "ENG-PC-07"
    assert by_ip["10.0.0.1"].role == "gateway" and by_ip["10.0.0.6"].role == "self"
    assert by_ip["10.0.0.1"].hostname == "router.plant.local"
    assert "Stage: Finding devices" in caplog.text and "Stage: Checking ports" in caplog.text
    assert "Progress: 6/6" in caplog.text


def test_probe_silent_examines_every_address(monkeypatch):
    def must_not_run(*a, **kw):
        raise AssertionError("phase 1 should be skipped")

    monkeypatch.setattr(discover, "find_devices", must_not_run)
    monkeypatch.setattr(discover, "arp_table", lambda: {})
    monkeypatch.setattr(discover, "lookup_names", lambda hosts: None)
    monkeypatch.setattr(discover, "identify_services", lambda hosts, timeout: None)
    seen = {}

    def fake_scan_ports(ips, ports, **kw):
        seen["ips"], seen["skip"] = list(ips), kw["skip_firewalled"]
        return {ip: discover.Host(ip=ip, answered=(ip == "10.0.0.2")) for ip in ips}

    monkeypatch.setattr(discover, "scan_ports", fake_scan_ports)
    hosts = discover.discover(Scope.parse("10.0.0.0/30"), probe_modbus_devices=False, skip_silent=False)
    assert seen == {"ips": ["10.0.0.1", "10.0.0.2"], "skip": False}
    assert [h.ip for h in hosts] == ["10.0.0.2"]  # nothing answered at .1


def test_find_devices_routed_uses_ping_and_tcp(monkeypatch):
    monkeypatch.setattr(discover, "ping_sweep", lambda ips, timeout, progress=None: {"10.9.0.1"})

    def fake_connect_scan(jobs, *, timeout, parallel, per_host, on_result=None, should_continue=None):
        for ip, ports in jobs.items():
            for port in ports:
                on_result(ip, port, "closed" if ip == "10.9.0.2" else "silent")
        return {}

    monkeypatch.setattr(discover, "connect_scan", fake_connect_scan)
    alive, macs = discover.find_devices(["10.9.0.1", "10.9.0.2", "10.9.0.3"], timeout=1, parallel=10,
                                        networks=[], own=set())
    assert alive == {"10.9.0.1": ["ping"], "10.9.0.2": ["tcp"]} and macs == {}


def test_arp_sweep_flags_entries_only_known_from_cache(monkeypatch):
    # .5 and .7 were already cached before the sweep; .9 answered ARP during it.
    tables = iter([
        {"10.0.0.5": "aa", "10.0.0.7": "bb"},
        {"10.0.0.5": "aa", "10.0.0.7": "bb", "10.0.0.9": "cc"},
        {"10.0.0.5": "aa", "10.0.0.7": "bb", "10.0.0.9": "cc"},
    ])
    monkeypatch.setattr(discover, "arp_table", lambda: next(tables))
    monkeypatch.setattr(discover, "_ping_socket", lambda: None)
    monkeypatch.setattr(discover.time, "sleep", lambda s: None)
    macs, pinged, cached = discover.arp_sweep(["10.0.0.5", "10.0.0.7", "10.0.0.9"])
    assert set(macs) == {"10.0.0.5", "10.0.0.7", "10.0.0.9"} and pinged == set()
    assert cached == {"10.0.0.5", "10.0.0.7"}


def test_verify_cached_keeps_present_and_drops_departed(monkeypatch):
    # .5 re-confirmed 0.1 s ago (after the sweep began); .7 failed its re-check; .8 is gone from the table.
    monkeypatch.setattr(discover, "neighbour_states", lambda: {
        "10.0.0.5": (0x02, 0.1), "10.0.0.7": (discover.NUD_FAILED, 50.0)})
    monkeypatch.setattr(discover.time, "sleep", lambda s: None)
    since = discover.time.monotonic() - 5
    assert discover.verify_cached({"10.0.0.5", "10.0.0.7", "10.0.0.8"}, since) == {"10.0.0.5"}


def test_verify_cached_reports_undecided_after_waiting(monkeypatch):
    monkeypatch.setattr(discover, "neighbour_states", lambda: {"10.0.0.5": (0x04, 999.0)})  # stale, old
    monkeypatch.setattr(discover.time, "sleep", lambda s: None)
    assert discover.verify_cached({"10.0.0.5"}, discover.time.monotonic(), max_wait=0.05) == {"10.0.0.5"}


def test_neighbour_states_never_raises():
    states = discover.neighbour_states()
    assert states is None or isinstance(states, dict)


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


def test_default_gateway_parsing(tmp_path):
    path = tmp_path / "route"
    path.write_text("Iface\tDestination\tGateway \tFlags\n"
                    "eth0\t00001CAC\t00000000\t0001\n"
                    "eth0\t00000000\t01001CAC\t0003\n")
    assert default_gateway(str(path)) == "172.28.0.1"
    assert default_gateway(str(tmp_path / "missing")) is None


def test_invalid_profile():
    with pytest.raises(ValueError):
        discover.discover(Scope.parse("10.0.0.1"), profile="everything")


def test_ping_never_raises():
    assert discover.ping("127.0.0.1", 1.0) in (True, False, None)


def test_local_networks_are_real_interfaces():
    for net in local_networks():
        assert isinstance(net, ipaddress.IPv4Network)
        assert not net.network_address.is_loopback
