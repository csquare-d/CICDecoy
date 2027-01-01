# inference/Dockerfile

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

ENV MODEL_CONFIG=/etc/cicdecoy/model-config.yaml
ENV PROFILES_DIR=/etc/cicdecoy/profiles
ENV PROMPTS_DIR=/etc/cicdecoy/prompts

EXPOSE 8000

ENTRYPOINT ["python", "-m", "uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8000"]
