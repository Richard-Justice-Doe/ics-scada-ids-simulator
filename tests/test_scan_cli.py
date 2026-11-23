"""Scanner CLI gates and audit trail (scanner/scan.py)."""
import json
import socket

from scanner.scan import main


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _args(tmp_path, *extra):
    return ["--jsonl", str(tmp_path / "f.jsonl"), "--markdown", str(tmp_path / "r.md"),
            "--devices-json", str(tmp_path / "devices.json"),
            "--audit-log", str(tmp_path / "audit.jsonl"), *extra]


def test_refuses_without_ticket(tmp_path, monkeypatch):
    monkeypatch.delenv("ICS_SCAN_TICKET", raising=False)
    assert main(_args(tmp_path, "--scope", "127.0.0.1/32", "--i-am-authorized")) == 2
    assert not (tmp_path / "audit.jsonl").exists()


def test_refuses_without_authorization(tmp_path, monkeypatch):
    monkeypatch.delenv("ICS_SCAN_AUTHORIZED", raising=False)
    assert main(_args(tmp_path, "--scope", "127.0.0.1/32", "--ticket", "CHG-1")) == 2


def test_scan_writes_report_and_audit(tmp_path):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        open_port = listener.getsockname()[1]
        closed_port = _free_port()
        rc = main(_args(tmp_path, "--scope", "127.0.0.1", "--i-am-authorized", "--ticket", "CHG-42",
                        "--operator", "tester", "--ports", f"{open_port},{closed_port}",
                        "--no-modbus-probe", "--timeout", "0.5"))
    assert rc == 0
    audit = [json.loads(l) for l in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [a["event"] for a in audit] == ["scan_start", "scan_end"]
    assert audit[0]["ticket"] == "CHG-42" and audit[0]["operator"] == "tester"
    assert audit[1]["hosts"] == 1
    report = (tmp_path / "r.md").read_text()
    assert "CHG-42" in report and str(open_port) in report and "## Devices found" in report
    devices = json.loads((tmp_path / "devices.json").read_text())
    assert [d["ip"] for d in devices] == ["127.0.0.1"]
    assert [s["port"] for s in devices[0]["services"]] == [open_port]
