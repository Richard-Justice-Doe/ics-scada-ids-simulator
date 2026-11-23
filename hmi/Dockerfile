FROM python:3.11-slim-bookworm

WORKDIR /app

COPY hmi/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared/ics_config.py /app/ics_config.py
COPY hmi/hmi_client.py /app/hmi_client.py

ENV PYTHONUNBUFFERED=1
CMD ["python", "-u", "/app/hmi_client.py"]
