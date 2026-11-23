# Rolling full-packet capture for incident evidence.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends tcpdump \
    && rm -rf /var/lib/apt/lists/*
