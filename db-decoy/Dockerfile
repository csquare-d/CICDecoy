FROM cgr.dev/chainguard/python:latest-dev AS builder

WORKDIR /build
COPY db-decoy/requirements.txt .
RUN pip install --no-cache-dir --target=/home/nonroot/deps -r requirements.txt

FROM cgr.dev/chainguard/python:latest

COPY --from=builder /home/nonroot/deps /opt/deps
ENV PYTHONPATH=/opt/deps
ENV PATH="/opt/deps/bin:$PATH"

WORKDIR /app
COPY db-decoy/*.py ./

ENV DECOY_NAME=db-decoy
ENV DECOY_TIER=2
ENV NATS_URL=nats://nats:4222
ENV MYSQL_PORT=3306
ENV POSTGRES_PORT=5432
ENV METRICS_PORT=9093
ENV AUTH_MODE=selective
ENV PG_AUTH_MODE=cleartext
ENV LOG_LEVEL=INFO

EXPOSE 3306
EXPOSE 5432
EXPOSE 9093

ENTRYPOINT ["python", "server.py"]
