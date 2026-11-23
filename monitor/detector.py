"""
ICS/SCADA network sensor: passive Modbus/TCP IDS for a SPAN/TAP port.

Runs against the Docker lab by default, or on a real OT segment with
ICS_SITE_CONFIG=/etc/ics/site.toml (see config/site.example.toml).

Listen-only: it never transmits on the monitored interface, so it is safe to
deploy on production OT networks. Detection logic lives in engine.py.
"""
from __future__ import annotations

import logging
import sys

import site_config
from alerts import AlertSink
from baseline import Baseline
from engine import Detector
from notify import Notifier

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
log = logging.getLogger("ics.detector")


def build(cfg: site_config.SiteConfig) -> Detector:
    notifier = Notifier(cfg.notify)
    sink = AlertSink(cfg.alert_log_path, notifier)
    baseline = Baseline(cfg.baseline_path, cfg.mode, cfg.learn_seconds)
    return Detector(cfg, sink, baseline)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format=LOG_FORMAT, stream=sys.stdout)
    try:
        cfg = site_config.load()
    except (OSError, ValueError) as exc:
        log.error("Invalid site configuration: %s", exc)
        return 2

    detector = build(cfg)
    log.info("ICS sensor starting for site %r on interface %s (listen-only)", cfg.name, cfg.iface)
    log.info("Modbus port %s | authorized writers %s | %d register ranges | baseline mode=%s",
             cfg.modbus_port, sorted(cfg.authorized_writers), len(cfg.ranges), detector.baseline.mode)
    log.info("Alerts -> %s | webhook=%s syslog=%s (min severity %s)",
             cfg.alert_log_path, "on" if cfg.notify.webhook_url else "off",
             cfg.notify.syslog_host or "off", cfg.notify.min_severity)

    from scapy.all import IP, TCP, IPv6, sniff  # type: ignore  # imported late: tests don't need scapy

    def on_packet(pkt) -> None:
        if TCP not in pkt:
            return
        tcp = pkt[TCP]
        if IP in pkt:
            ip = pkt[IP]
            length = ip.len - ip.ihl * 4 - tcp.dataofs * 4
        elif IPv6 in pkt:
            ip = pkt[IPv6]
            length = ip.plen - tcp.dataofs * 4
        else:
            return
        if length <= 0:
            return
        # Slice by the IP length so Ethernet trailer padding is never parsed as Modbus.
        payload = bytes(tcp.payload)[:length]
        try:
            detector.process_segment(ip.src, tcp.sport, ip.dst, tcp.dport, tcp.seq, payload)
        except Exception:  # noqa: BLE001 - one bad packet must not kill the sensor
            log.exception("Detector error; packet skipped")

    sniff(iface=cfg.iface, filter=f"tcp port {cfg.modbus_port}", prn=on_packet, store=False)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        log.info("Sensor stopped")
    except PermissionError:
        log.error("Need NET_RAW/NET_ADMIN to sniff; check cap_add / run as root")
        sys.exit(1)
