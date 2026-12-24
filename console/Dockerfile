# ICS Security Console: web UI with the "Scan now" button.
# Runs separately from the passive sensor so the sensor never sends traffic.
# Build from the repo root:  docker build -f console/Dockerfile -t ics-console .
FROM python:3.11-slim-bookworm

COPY console/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared/ /app/shared/
COPY scanner/ /app/scanner/
COPY monitor/app.py monitor/scan_runner.py monitor/scheduler.py monitor/users.py monitor/sites.py /app/
# The sensor's Modbus detection engine, for passive analysis of uploaded traffic captures.
COPY monitor/engine.py monitor/baseline.py /app/
# Ask AI tab and live AI status (talks to the Ollama server in OLLAMA_URL).
COPY analyst/ /app/analyst/
COPY monitor/ui/ /app/ui/

# Web-facing: run unprivileged. Scans use plain TCP connects (no raw sockets).
RUN useradd --create-home --uid 10001 console \
    && mkdir -p /var/lib/ics-console/scans && chown -R console /var/lib/ics-console
USER console
WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    SCANNER_HOME=/app \
    SCAN_OUTPUT_DIR=/var/lib/ics-console/scans
EXPOSE 8080
CMD ["python", "-u", "/app/app.py"]
