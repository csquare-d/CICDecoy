FROM cgr.dev/chainguard/python:latest-dev@sha256:456e102a3d93ca410cc96fb697cb2f12e608a3cfe94daafb53006ef7bfc3958a AS builder

WORKDIR /build
COPY k8s-decoy/requirements.txt .
RUN pip install --no-cache-dir --target=/home/nonroot/deps -r requirements.txt

FROM cgr.dev/chainguard/python:latest@sha256:239da264373ca54bfbb56de061222d39bc67a5f4880fba71f3dac6da970b2dc0

COPY --from=builder /home/nonroot/deps /opt/deps
ENV PYTHONPATH=/opt/deps
ENV PATH="/opt/deps/bin:$PATH"

WORKDIR /app
COPY k8s-decoy/*.py ./

ENV K8S_PORT=6443
ENV DECOY_NAME=k8s-api-01
ENV NATS_URL=nats://nats:4222
ENV LOG_LEVEL=INFO

EXPOSE 6443

ENTRYPOINT ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "6443"]
