# Offline AI analyst: advisory triage of alerts and scan findings.
# Build from the repo root:  docker build -f analyst/Dockerfile -t ics-analyst .
#
# Compose runs it with every capability dropped, a read-only root filesystem
# and only the internal `ai-internal` network (no internet, no OT network).
# It runs as uid 0 *without capabilities* so it can write the bind-mounted
# logs/analyst directory Docker creates as root; it cannot read files it does
# not own unless they are world-readable, and cannot bind ports < 1024.
FROM python:3.11-slim-bookworm

COPY analyst/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared/ /app/shared/
COPY analyst/ /app/analyst/

WORKDIR /app
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app
CMD ["python", "-u", "-m", "analyst.service", "run"]
