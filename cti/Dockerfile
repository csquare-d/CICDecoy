# cti/collector/Dockerfile

FROM cgr.dev/chainguard/python:latest-dev@sha256:bc3d1675c95ac03f54b038e6605e8d9234b86ac07cb3a4941826bdb7e1ee49c5 AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --target=/home/nonroot/deps -r requirements.txt

FROM cgr.dev/chainguard/python:latest@sha256:6a6c98d31abfcdfe7c2af1ff6195ef4288fcdf803dafdbd13069308e2bad2b89

COPY --from=builder /home/nonroot/deps /opt/deps
ENV PYTHONPATH=/opt/deps
ENV PATH="/opt/deps/bin:$PATH"

WORKDIR /app
COPY *.py ./

ENV NATS_URL=nats://nats:4222
ENV DB_DSN=postgresql://cicdecoy:cicdecoy@timescaledb:5432/cicdecoy

EXPOSE 9090

ENTRYPOINT ["python", "pipeline.py"]
