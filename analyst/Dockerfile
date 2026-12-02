# ICS analyst: groups alerts into incidents and writes plain-English summaries,
# and reviews each finished scan (what to fix first), with a local Ollama model
# and a rule-based fallback. Standard library only.
# Build from the repo root:  docker build -f analyst/Dockerfile -t ics-analyst .
FROM python:3.11-slim-bookworm

COPY analyst/ /app/analyst/
COPY shared/device_inventory.py shared/site_memory.py /app/shared/

RUN useradd --create-home --uid 10002 analyst \
    && mkdir -p /var/lib/ics-analyst && chown analyst /var/lib/ics-analyst
USER analyst
WORKDIR /app

ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app:/app/shared
CMD ["python", "-u", "-m", "analyst.run"]
