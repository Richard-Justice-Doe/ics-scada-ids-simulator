FROM python:3.11-slim-bookworm

WORKDIR /app

COPY plc/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared/ics_config.py /app/ics_config.py
COPY plc/plc_server.py /app/plc_server.py

ENV PYTHONUNBUFFERED=1
CMD ["python", "-u", "/app/plc_server.py"]
