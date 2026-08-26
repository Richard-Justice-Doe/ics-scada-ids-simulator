FROM python:3.11-slim-bookworm

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 \
        iputils-ping \
        libpcap0.8 \
        tcpdump \
    && rm -rf /var/lib/apt/lists/*

COPY monitor/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared/ics_config.py /app/ics_config.py
COPY monitor/detector.py /app/detector.py
COPY monitor/report_generator.py /app/report_generator.py
COPY monitor/app.py /app/app.py
COPY monitor/start.sh /app/start.sh
RUN chmod +x /app/start.sh

ENV PYTHONUNBUFFERED=1
CMD ["/app/start.sh"]
