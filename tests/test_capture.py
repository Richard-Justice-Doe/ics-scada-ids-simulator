"""Passive capture analysis: pcap/pcapng reading, device building, findings, CLI and console upload."""
import io
import json
import re
import struct
import time
from pathlib import Path

import pytest

from scanner import capture
from scanner.pcapread import CaptureError, frames, is_capture, packets

PLC, HMI, ROGUE, WEB = "10.0.0.10", "10.0.0.20", "10.0.0.66", "8.8.8.8"
MACS = {PLC: "00:80:f4:00:00:10", HMI: "00:0c:29:00:00:20", ROGUE: "00:0c:29:00:00:66",
        WEB: "00:00:5e:00:01:01"}  # the router's MAC for internet traffic


def _ip4(ip):
    return bytes(int(x) for x in ip.split("."))


def _csum_free_ipv4(src, dst, proto, payload):
    total = 20 + len(payload)
    return (bytes([0x45, 0]) + total.to_bytes(2, "big") + b"\x00\x01\x40\x00\x40" + bytes([proto])
            + b"\x00\x00" + _ip4(src) + _ip4(dst) + payload)


def tcp(src, dst, sport, dport, flags=0x18, seq=1, data=b"", vlan=False):
    seg = (sport.to_bytes(2, "big") + dport.to_bytes(2, "big") + seq.to_bytes(4, "big") + b"\x00" * 4
           + bytes([0x50, flags]) + b"\xff\xff\x00\x00\x00\x00" + data)
    eth = bytes.fromhex(MACS.get(dst, "02:00:00:00:00:01").replace(":", "")) \
        + bytes.fromhex(MACS.get(src, "02:00:00:00:00:02").replace(":", ""))
    if vlan:
        eth += b"\x81\x00\x00\x64"
    return eth + b"\x08\x00" + _csum_free_ipv4(src, dst, 6, seg)


def arp(ip, mac):
    m = bytes.fromhex(mac.replace(":", ""))
    body = b"\x00\x01\x08\x00\x06\x04\x00\x02" + m + _ip4(ip) + b"\x00" * 6 + _ip4("10.0.0.1")
    return b"\xff" * 6 + m + b"\x08\x06" + body


def modbus_write(tid, register, value):
    pdu = bytes([6]) + register.to_bytes(2, "big") + value.to_bytes(2, "big")
    return tid.to_bytes(2, "big") + b"\x00\x00" + (len(pdu) + 1).to_bytes(2, "big") + b"\x01" + pdu


def modbus_read(tid):
    pdu = bytes([3]) + (0).to_bytes(2, "big") + (2).to_bytes(2, "big")
    return tid.to_bytes(2, "big") + b"\x00\x00" + (len(pdu) + 1).to_bytes(2, "big") + b"\x01" + pdu


def pcap_bytes(frames_, nano=False):
    out = io.BytesIO()
    out.write(struct.pack("<IHHiIII", 0xA1B23C4D if nano else 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, frame in enumerate(frames_):
        out.write(struct.pack("<IIII", 1_764_000_000 + i, 0, len(frame), len(frame)) + frame)
    return out.getvalue()


def pcapng_bytes(frames_):
    def block(btype, body):
        body += b"\x00" * (-len(body) % 4)
        length = len(body) + 12
        return struct.pack("<II", btype, length) + body + struct.pack("<I", length)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HHB3x", 9, 1, 6) + b"\x00\x00\x00\x00")
    for i, frame in enumerate(frames_):
        ts = (1_764_000_000 + i) * 1_000_000
        out += block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(frame), len(frame)) + frame)
    return out


def plant_traffic(rogue_writes=True):
    f = [arp(PLC, MACS[PLC]),
         tcp(HMI, PLC, 40000, 502, flags=0x02, seq=100),
         tcp(PLC, HMI, 502, 40000, flags=0x12, seq=500),
         tcp(HMI, PLC, 40000, 502, seq=101, data=modbus_read(1)),
         tcp(HMI, PLC, 40000, 502, seq=113, data=modbus_write(2, 10, 5))]
    if rogue_writes:
        f.append(tcp(ROGUE, PLC, 41000, 502, seq=1, data=modbus_write(3, 10, 999), vlan=True))
    f.append(tcp(PLC, WEB, 50000, 443, flags=0x02, seq=7))  # PLC phones home
    f.append(tcp(PLC, "10.0.0.99", 50001, 80, flags=0x02))  # SYN to an address that never answers
    return f


def _run(frames_, cfg=None, inventory=None):
    analysis = capture.analyse(io.BytesIO(pcap_bytes(frames_)), cfg=cfg)
    hosts = capture.build_hosts(analysis)
    findings = capture.capture_findings(analysis, hosts, inventory=inventory)
    return analysis, hosts, findings


# ------------------------------------------------------------------ reader
def test_pcap_and_pcapng_read_the_same_packets():
    f = plant_traffic()
    a = list(packets(io.BytesIO(pcap_bytes(f))))
    b = list(packets(io.BytesIO(pcapng_bytes(f))))
    n = list(packets(io.BytesIO(pcap_bytes(f, nano=True))))
    assert len(a) == len(b) == len(n) == len(f)
    assert [(p.src, p.dst, p.proto, p.sport, p.dport) for p in a] == [(p.src, p.dst, p.proto, p.sport, p.dport) for p in b]
    assert a[0].proto == "arp" and a[0].src == PLC and a[0].src_mac == MACS[PLC]
    assert a[5].src == ROGUE and a[5].payload == modbus_write(3, 10, 999)  # through the VLAN tag
    assert abs(b[1].ts - a[1].ts) < 1e-3 and abs(n[1].ts - a[1].ts) < 1e-3


@pytest.mark.parametrize("data", [b"", b"hello world, not a capture", b"\x00" * 64])
def test_non_captures_are_refused(data):
    assert not is_capture(data)
    with pytest.raises(CaptureError):
        list(frames(io.BytesIO(data)))


def test_hostile_lengths_and_truncation():
    good = pcap_bytes(plant_traffic())
    assert len(list(packets(io.BytesIO(good[:-10])))) == len(plant_traffic()) - 1  # cut off: keep the rest
    huge = good[:24] + struct.pack("<IIII", 0, 0, 0x7FFFFFFF, 0x7FFFFFFF)
    with pytest.raises(CaptureError):
        list(frames(io.BytesIO(huge)))
    bad_ng = pcapng_bytes(plant_traffic())[:60] + struct.pack("<II", 6, 7)
    with pytest.raises(CaptureError):
        list(frames(io.BytesIO(bad_ng)))


# ------------------------------------------------------------------ analysis
def test_devices_services_and_macs():
    analysis, hosts, _ = _run(plant_traffic())
    by_ip = {h.ip: h for h in hosts}
    assert set(by_ip) == {PLC, HMI, ROGUE}  # no internet address, no silent 10.0.0.99
    assert by_ip[PLC].open_ports == {502: "Modbus/TCP"} and by_ip[PLC].mac == MACS[PLC]
    assert by_ip[HMI].open_ports == {}
    assert analysis.obs[PLC].modbus_clients == {HMI, ROGUE}
    devices = {d["ip"]: d for d in capture.device_records(analysis, hosts, [])}
    assert devices[HMI]["type"].startswith("Modbus client") and devices[PLC]["talks_to"] == [HMI, ROGUE]
    assert devices[PLC]["internet_peers"] == 1


def test_findings_without_approved_writer_list():
    _, _, findings = _run(plant_traffic())
    titles = {(f.host, f.title): f for f in findings}
    noauth = titles[(PLC, "Modbus/TCP has no authentication or encryption")]
    assert HMI in noauth.detail and ROGUE in noauth.detail
    assert titles[(PLC, "Industrial device talks to the internet")].severity == "HIGH"
    writes = [f for f in findings if f.title.startswith("Modbus writes seen")]
    assert {f.evidence["source"] for f in writes} == {HMI, ROGUE}
    assert all(f.severity == "MEDIUM" and "confirm this one" in f.detail for f in writes)
    assert "seen answering in the traffic capture" in titles[(PLC, "Modbus/TCP service reachable")].detail


def test_findings_with_approved_writer_list():
    import site_config
    cfg = site_config.parse({"clients": {"authorized_writers": [HMI]}})
    _, _, findings = _run(plant_traffic(), cfg=cfg)
    unauth = [f for f in findings if f.title == "Modbus write from a host not on the approved list"]
    assert [(f.host, f.evidence["source"], f.severity) for f in unauth] == [(PLC, ROGUE, "HIGH")]
    assert not any(f.title.startswith("Modbus writes seen") for f in findings)


def test_internet_client_on_industrial_port_is_critical():
    f = [tcp(WEB, PLC, 33333, 502, flags=0x02), tcp(PLC, WEB, 502, 33333, flags=0x12)]
    _, _, findings = _run(f)
    crit = [x for x in findings if x.title == "Industrial protocol used from the internet"]
    assert crit and crit[0].severity == "CRITICAL" and WEB in crit[0].detail


def test_unknown_devices_against_inventory():
    _, _, findings = _run(plant_traffic(), inventory={PLC: {"name": "PLC-1"}, HMI: {"name": "HMI-1"}})
    assert [f.host for f in findings if f.title.startswith("Unknown device")] == [ROGUE]


# ------------------------------------------------------------------ command line
def test_cli_writes_scan_compatible_results(tmp_path):
    pcap = tmp_path / "plant.pcapng"
    pcap.write_bytes(pcapng_bytes(plant_traffic()))
    out = {k: tmp_path / f for k, f in (("jsonl", "findings.jsonl"), ("devices", "devices.json"),
                                       ("md", "assessment.md"), ("alerts", "alerts.jsonl"), ("audit", "audit.jsonl"))}
    rc = capture.main(["--pcap", str(pcap), "--ticket", "CHG-9", "--operator", "amy", "--jsonl", str(out["jsonl"]),
                       "--devices-json", str(out["devices"]), "--markdown", str(out["md"]),
                       "--alerts-jsonl", str(out["alerts"]), "--audit-log", str(out["audit"]), "--delete-after"])
    assert rc == 0 and not pcap.exists()
    devices = json.loads(out["devices"].read_text())
    assert {d["ip"] for d in devices} == {PLC, HMI, ROGUE} and all(d["found_by"] == ["capture"] for d in devices)
    assert "No packets were sent" in out["md"].read_text(encoding="utf-8")
    assert json.loads(out["alerts"].read_text().splitlines()[0])["alert_type"] == "UNAUTHORIZED_WRITE"
    audit = json.loads(out["audit"].read_text())
    assert audit["event"] == "capture_analysis" and len(audit["sha256"]) == 64 and audit["ticket"] == "CHG-9"


def test_cli_rejects_garbage(tmp_path):
    bad = tmp_path / "x.pcap"
    bad.write_bytes(b"definitely not a capture")
    rc = capture.main(["--pcap", str(bad), "--ticket", "T", "--jsonl", str(tmp_path / "f"),
                       "--devices-json", str(tmp_path / "d"), "--markdown", str(tmp_path / "m")])
    assert rc == 2


# ------------------------------------------------------------------ console upload
@pytest.fixture
def console(tmp_path):
    from app import create_app
    from scan_runner import ScanManager
    ROOT = Path(__file__).resolve().parent.parent
    manager = ScanManager(str(tmp_path / "scans"), "auto", scanner_home=str(ROOT), detect=lambda: [])
    client = create_app(["/nonexistent"], allow_no_auth=True, scan_manager=manager).test_client()
    page = client.get("/").get_data(as_text=True)
    token = re.search(r'name="csrf-token" content="([^"]+)"', page).group(1)
    return client, {"X-CSRF-Token": token}, tmp_path / "scans"


def _upload(client, headers, data, name="plant.pcapng", ticket="CHG-1", authorized="true"):
    return client.post("/api/capture", headers=headers, content_type="multipart/form-data",
                       data={"file": (io.BytesIO(data), name), "ticket": ticket, "authorized": authorized})


def test_console_upload_runs_passive_analysis(console):
    client, headers, scans = console
    resp = _upload(client, headers, pcapng_bytes(plant_traffic()))
    assert resp.status_code == 202, resp.get_json()
    meta = resp.get_json()
    assert meta["kind"] == "capture" and meta["scope"] == "capture: plant.pcapng"
    deadline = time.time() + 60
    while client.get("/api/scan/status").get_json()["status"] == "running" and time.time() < deadline:
        time.sleep(0.2)
    status = client.get("/api/scan/status").get_json()
    assert status["status"] == "done", status["log"][-5:]
    assert not (scans / meta["id"] / "capture.pcap").exists()  # deleted after analysis
    results = client.get(f"/api/scan/{meta['id']}").get_json()
    assert {d["ip"] for d in results["devices"]} == {PLC, HMI, ROGUE}
    from device_inventory import network_devices
    devices = {d["ip"]: d for d in network_devices(scans_dir=str(scans))}
    assert devices[PLC]["seen_by"] == ["capture"] and HMI in devices[PLC]["talks_to"]
    assert client.get(f"/api/scan/{meta['id']}/report").status_code == 200


@pytest.mark.parametrize("kwargs,status,needle", [
    ({"authorized": "false"}, 400, "authorized"),
    ({"ticket": ""}, 400, "ticket"),
    ({"name": "notes.txt"}, 400, ".pcap"),
    ({"name": "fake.pcap"}, 400, "not a pcap"),
])
def test_console_upload_refuses_bad_requests(console, kwargs, status, needle):
    client, headers, scans = console
    data = b"this is not a capture" if kwargs.get("name") == "fake.pcap" else pcap_bytes(plant_traffic())
    resp = _upload(client, headers, data, **kwargs)
    assert resp.status_code == status and needle in resp.get_json()["error"]
    assert not any(scans.iterdir())  # nothing left behind


def test_console_upload_needs_csrf_and_scanning(console, tmp_path):
    client, _, _ = console
    assert _upload(client, {}, pcap_bytes(plant_traffic())).status_code == 403
    from app import create_app
    off = create_app(["/nonexistent"], allow_no_auth=True).test_client()
    token = re.search(r'name="csrf-token" content="([^"]+)"', off.get("/").get_data(as_text=True)).group(1)
    assert _upload(off, {"X-CSRF-Token": token}, pcap_bytes(plant_traffic())).status_code == 403
