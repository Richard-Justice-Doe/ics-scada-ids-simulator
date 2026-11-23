FROM python:3.11-slim-bookworm
WORKDIR /app
COPY shared/ /opt/shared/
COPY sensor/eve_bridge.py /app/eve_bridge.py
RUN useradd --create-home --uid 10001 bridge
USER bridge
ENV PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/shared
CMD ["python", "-u", "/app/eve_bridge.py"]
