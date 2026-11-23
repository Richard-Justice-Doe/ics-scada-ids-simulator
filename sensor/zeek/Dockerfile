# Zeek with CISA's ICSNPP protocol parsers (Modbus, DNP3, S7comm, BACnet, EtherNet/IP).
# Produces modbus_*.log, dnp3_*.log, s7comm*.log, bacnet*.log, enip*.log, conn.log, etc.
#
# NOTE: the ICSNPP packages compile plugins at build time. If this build
# fails in your environment, CISA's Malcolm (https://github.com/cisagov/Malcolm)
# ships Zeek + ICSNPP + Suricata + dashboards pre-built and is the turnkey option.
# Pin the base image by digest for reproducible production builds.
FROM zeek/zeek:lts

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake git libpcap-dev zlib1g-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

RUN zkg autoconfig --force \
    && zkg refresh \
    && zkg install --force \
        icsnpp-modbus \
        icsnpp-dnp3 \
        icsnpp-s7comm \
        icsnpp-bacnet \
        icsnpp-enip

COPY sensor/zeek/site.zeek /opt/sensor/site.zeek
WORKDIR /logs
