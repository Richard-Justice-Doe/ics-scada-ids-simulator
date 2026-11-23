"""
Canary: a low-interaction honeypot for ICS networks.

Deploy it on UNUSED IP addresses inside the OT network. Nothing legitimate
ever connects to it, so every connection is a high-confidence signal: a
scanner, a worm, or an intruder exploring the network.

It listens on decoy ICS and IT ports, records the first bytes the client
sends (for Modbus, the function code it tried), never answers with real
protocol data, and closes the connection. It cannot be used to reach
anything else: there is no forwarding, no shell, no file system access.
"""
from __future__ import annotations

import asyncio
import functools
import logging
import os
import sys
import time
from typing import Callable

import site_config
from alerts import AlertSink
from modbus import fc_name
from notify import Notifier

log = logging.getLogger("ics.canary")

DEFAULT_PORTS = {
    502: "Modbus/TCP",
    102: "Siemens S7comm",
    20000: "DNP3",
    44818: "EtherNet/IP",
    2404: "IEC 60870-5-104",
    23: "Telnet",
    80: "HTTP",
    445: "SMB",
}

READ_BYTES = 256
READ_TIMEOUT = 3.0
MAX_CONNECTIONS = 128
COOLDOWN_SECONDS = 60.0
_COOLDOWN_LIMIT = 50_000


class Canary:
    def __init__(
        self,
        sink: AlertSink,
        ports: dict[int, str],
        *,
        bind: str = "0.0.0.0",
        cooldown: float = COOLDOWN_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.sink = sink
        self.ports = ports
        self.bind = bind
        self.cooldown = cooldown
        self._clock = clock
        self._last: dict[tuple[str, int], float] = {}
        self._active = 0
        self.servers: list[asyncio.base_events.Server] = []

    async def start(self) -> list[int]:
        """Bind every port that can be bound. Returns the ports actually listening."""
        bound = []
        for port, service in self.ports.items():
            try:
                server = await asyncio.start_server(
                    functools.partial(self._handle, service), host=self.bind, port=port,
                )
            except OSError as exc:
                log.error("Cannot listen on %s:%s (%s): %s", self.bind, port, service, exc)
                continue
            self.servers.append(server)
            bound.append(server.sockets[0].getsockname()[1])
        return bound

    async def close(self) -> None:
        for server in self.servers:
            server.close()
            await server.wait_closed()

    async def _handle(self, service: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        local = writer.get_extra_info("sockname") or ("?", 0)
        if self._active >= MAX_CONNECTIONS:
            writer.close()
            return
        self._active += 1
        data = b""
        try:
            data = await asyncio.wait_for(reader.read(READ_BYTES), READ_TIMEOUT)
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            self._active -= 1
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass
        self.record(peer[0], local[0], local[1], service, data)

    def record(self, src: str, dst: str, port: int, service: str, data: bytes) -> dict | None:
        now = self._clock()
        key = (src, port)
        last = self._last.get(key)
        if last is not None and now - last < self.cooldown:
            return None
        if len(self._last) >= _COOLDOWN_LIMIT:
            self._last.clear()
        self._last[key] = now

        detail = (f"Connection to decoy {service} port {port} on canary {dst}; "
                  "no legitimate system uses this host")
        if service == "Modbus/TCP" and len(data) >= 8:
            fc = data[7]
            detail += f". Client sent Modbus {fc_name(fc)} (FC{fc})"
        elif data:
            detail += f". Client sent {len(data)} bytes"
        return self.sink.emit(
            "HONEYPOT_TOUCH", "CRITICAL", src, dst, detail,
            technique="T0846", asset="canary",
            extra={"port": port, "service": service, "first_bytes_hex": data[:64].hex()},
        )


def parse_ports(raw: str | None) -> dict[int, str]:
    if not raw:
        return dict(DEFAULT_PORTS)
    ports = {}
    for token in raw.replace(",", " ").split():
        port = int(token)
        if not 0 < port < 65536:
            raise ValueError(f"invalid port {token}")
        ports[port] = DEFAULT_PORTS.get(port, f"tcp/{port}")
    return ports


async def run() -> int:
    cfg = site_config.load()
    sink = AlertSink(os.environ.get("CANARY_ALERT_LOG", "/var/log/ics/alerts.jsonl"), Notifier(cfg.notify))
    canary = Canary(sink, parse_ports(os.environ.get("CANARY_PORTS")),
                    bind=os.environ.get("CANARY_BIND", "0.0.0.0"))
    bound = await canary.start()
    if not bound:
        log.error("No ports could be bound; exiting")
        return 1
    log.info("Canary listening on %s ports %s", canary.bind, sorted(bound))
    await asyncio.Event().wait()
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                        stream=sys.stdout)
    try:
        sys.exit(asyncio.run(run()))
    except KeyboardInterrupt:
        pass
