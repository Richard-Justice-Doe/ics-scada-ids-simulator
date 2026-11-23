"""Honeypot canary (honeypot/canary.py) over a real localhost socket."""
import asyncio

import pytest
from frames import adu

from alerts import AlertSink
from canary import Canary, parse_ports


async def _touch(port: int, payload: bytes) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(payload)
    await writer.drain()
    await reader.read()  # canary closes the connection
    writer.close()


def test_connection_raises_critical_alert(tmp_path):
    sink = AlertSink(str(tmp_path / "alerts.jsonl"), console=False)

    async def scenario():
        canary = Canary(sink, {0: "Modbus/TCP"}, bind="127.0.0.1")
        port = (await canary.start())[0]
        await _touch(port, adu(1, bytes([43, 0x0E, 1, 0])))
        for _ in range(50):
            if sink.recent:
                break
            await asyncio.sleep(0.05)
        await canary.close()

    asyncio.run(scenario())
    alert = sink.recent[0]
    assert alert["alert_type"] == "HONEYPOT_TOUCH" and alert["severity"] == "CRITICAL"
    assert alert["source_ip"] == "127.0.0.1"
    assert "FC43" in alert["details"]
    assert alert["attack"]["id"] == "T0846"


def test_cooldown_limits_log_flooding(tmp_path):
    sink = AlertSink(str(tmp_path / "a.jsonl"), console=False)
    now = [0.0]
    canary = Canary(sink, {}, clock=lambda: now[0], cooldown=60)
    assert canary.record("10.0.0.9", "10.0.0.250", 502, "Modbus/TCP", b"")
    assert canary.record("10.0.0.9", "10.0.0.250", 502, "Modbus/TCP", b"") is None
    assert canary.record("10.0.0.9", "10.0.0.250", 23, "Telnet", b"")  # other port
    now[0] = 61
    assert canary.record("10.0.0.9", "10.0.0.250", 502, "Modbus/TCP", b"")
    assert len(sink.recent) == 3


def test_parse_ports():
    assert parse_ports("502, 23")[502] == "Modbus/TCP"
    assert parse_ports(None)[102] == "Siemens S7comm"
    with pytest.raises(ValueError):
        parse_ports("70000")
