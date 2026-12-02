"""Windows discovery helpers (scanner/winnet.py): parsers run on every OS, live calls only on Windows."""
import ipaddress
import sys

import pytest

from scanner import winnet

ARP_OUTPUT = """
Interface: 192.168.100.43 --- 0x5
  Internet Address      Physical Address      Type
  192.168.100.1         a4-91-b1-0c-22-7f     dynamic
  192.168.100.20        00-1d-9c-aa-bb-cc     dynamic
  192.168.100.255       ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  239.255.255.250       01-00-5e-7f-ff-fa     static

Interface: 172.17.96.1 --- 0x1c
  Internet Address      Physical Address      Type
  172.17.96.2           00-15-5d-01-02-03     dynamic
  172.17.96.9           00-00-00-00-00-00     invalid
"""


def test_parse_arp_keeps_real_devices_only():
    assert winnet.parse_arp(ARP_OUTPUT) == {
        "192.168.100.1": "a4:91:b1:0c:22:7f",
        "192.168.100.20": "00:1d:9c:aa:bb:cc",
        "172.17.96.2": "00:15:5d:01:02:03",
    }


def test_parse_ip_addresses_skips_virtual_and_unusable():
    rows = [
        {"IPAddress": "192.168.100.43", "PrefixLength": 24, "InterfaceAlias": "Wi-Fi"},
        {"IPAddress": "10.20.30.7", "PrefixLength": 16, "InterfaceAlias": "Ethernet 2"},
        {"IPAddress": "172.17.96.1", "PrefixLength": 20, "InterfaceAlias": "vEthernet (WSL)"},
        {"IPAddress": "127.0.0.1", "PrefixLength": 8, "InterfaceAlias": "Loopback Pseudo-Interface 1"},
        {"IPAddress": "169.254.10.2", "PrefixLength": 16, "InterfaceAlias": "Ethernet 3"},
        {"IPAddress": "bogus", "PrefixLength": 24, "InterfaceAlias": "X"},
        "junk",
    ]
    assert winnet.parse_ip_addresses(rows) == [ipaddress.ip_interface("192.168.100.43/24"),
                                               ipaddress.ip_interface("10.20.30.7/16")]


def test_parse_default_route_picks_lowest_metric():
    rows = [{"NextHop": "0.0.0.0", "RouteMetric": 0, "InterfaceMetric": 1},
            {"NextHop": "10.0.0.1", "RouteMetric": 0, "InterfaceMetric": 50},
            {"NextHop": "192.168.100.1", "RouteMetric": 0, "InterfaceMetric": 35}]
    assert winnet.parse_default_route(rows) == "192.168.100.1"
    assert winnet.parse_default_route([]) is None


def test_ping_many_is_empty_when_unavailable(monkeypatch):
    monkeypatch.setattr(winnet, "ping_available", lambda: False)
    assert winnet.ping_many(["10.0.0.1"]) == set()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_windows_live_helpers():
    assert winnet.ping_available()
    assert winnet.ping_one("127.0.0.1", 1.0)
    assert not winnet.ping_one("192.0.2.1", 0.3)  # TEST-NET-1: never answers
    assert isinstance(winnet.arp_table(), dict)
