FROM python:3.11-slim-bookworm

WORKDIR /app
COPY shared/ /opt/shared/
COPY honeypot/canary.py /app/canary.py

# The canary faces attackers: run unprivileged. Low ports are allowed via the
# net.ipv4.ip_unprivileged_port_start sysctl set in compose.
RUN useradd --create-home --uid 10001 canary \
    && mkdir -p /var/log/ics && chown canary /var/log/ics
USER canary

ENV PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/shared
CMD ["python", "-u", "/app/canary.py"]
