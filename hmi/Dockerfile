FROM python:3.11-slim-bookworm

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 \
        iputils-ping \
        libpcap0.8 \
        tcpdump \
    && rm -rf /var/lib/apt/lists/*

COPY hmi/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared/ics_config.py /app/ics_config.py
COPY hmi/hmi_client.py /app/hmi_client.py

ENV PYTHONUNBUFFERED=1
CMD ["python", "-u", "/app/hmi_client.py"]
