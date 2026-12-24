# dolos/Dockerfile
#
# Container image for running Dolos as a Kubernetes init container.
# Generates deception content at pod startup, writing artifacts
# to a shared volume that the decoy container mounts.

FROM cgr.dev/chainguard/python:latest-dev AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --target=/home/nonroot/deps -r requirements.txt

FROM cgr.dev/chainguard/python:latest

COPY --from=builder /home/nonroot/deps /opt/deps
ENV PYTHONPATH=/opt/deps:/app

WORKDIR /app
COPY __init__.py models.py profile.py client.py engine.py __main__.py ./
COPY profiles/ ./profiles/

ENV DOLOS_ENDPOINT="http://localhost:11434"
ENV DOLOS_MODEL="llama3.1:8b"
ENV DOLOS_OUTPUT="/generated"
ENV DOLOS_PROFILE="sre-workstation"

ENTRYPOINT ["/bin/sh", "-c", \
    "python -m __main__ generate \
     --endpoint \"$DOLOS_ENDPOINT\" \
     --model \"$DOLOS_MODEL\" \
     --output \"$DOLOS_OUTPUT\" \
     --profile \"$DOLOS_PROFILE\""]
