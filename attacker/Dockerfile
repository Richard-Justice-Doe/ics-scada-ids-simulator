FROM python:3.11-slim-bookworm

WORKDIR /app

COPY attacker/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared/ics_config.py /app/ics_config.py
COPY attacker/attacker.py /app/attacker.py

ENV PYTHONUNBUFFERED=1
# Opt-in only: compose profile "attack". Never start automatically.
CMD ["python", "-u", "/app/attacker.py", "--help"]
