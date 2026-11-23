# ICS assessment scanner image.
# Build from the repo root:  docker build -f scanner/Dockerfile -t ics-scanner .
# Run (authorized use only); output lands in ./out:
#   docker run --rm --network host --user "$(id -u):$(id -g)" -v "$PWD/out:/work/logs" \
#       ics-scanner --scope 10.20.30.0/24 --i-am-authorized --ticket CHG-1234
FROM python:3.11-slim-bookworm

COPY scanner/requirements.txt /app/scanner/requirements.txt
RUN pip install --no-cache-dir -r /app/scanner/requirements.txt

COPY shared/ /app/shared/
COPY scanner/ /app/scanner/

# Connect scans + read-only Modbus need no privileges.
RUN useradd --create-home --uid 10001 scanner \
    && mkdir -p /work/logs && chown -R scanner /work
USER scanner
WORKDIR /work

ENV PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app
ENTRYPOINT ["python", "-m", "scanner.scan"]
CMD ["--help"]
