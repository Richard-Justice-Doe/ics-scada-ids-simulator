FROM python:3.11-slim-bookworm

WORKDIR /app

# libpcap for scapy; tcpdump for analysts collecting evidence.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 \
        tcpdump \
    && rm -rf /var/lib/apt/lists/*

COPY monitor/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared/ /opt/shared/
COPY monitor/ /app/

ENV PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/shared
# Runs as root: raw packet capture needs NET_RAW. The container gets only
# NET_RAW/NET_ADMIN via compose and never transmits on the capture interface.
CMD ["/bin/sh", "/app/start.sh"]
