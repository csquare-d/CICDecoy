# ── Stage 1: Build React frontend ────────────────────
FROM cgr.dev/chainguard/node:latest@sha256:7cd060aa046702da869311ee1e03489472f985498a810ccd2bd5d926215ce21c AS frontend

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY index.html vite.config.js ./
COPY src/ src/
RUN npm run build

# ── Stage 2: Install Python deps ────────────────────
FROM cgr.dev/chainguard/python:latest-dev@sha256:bc3d1675c95ac03f54b038e6605e8d9234b86ac07cb3a4941826bdb7e1ee49c5 AS backend-builder

WORKDIR /build
COPY requirements.txt ./
RUN pip install --no-cache-dir --target=/home/nonroot/deps -r requirements.txt

# ── Stage 3: Minimal runtime ────────────────────────
FROM cgr.dev/chainguard/python:latest@sha256:6a6c98d31abfcdfe7c2af1ff6195ef4288fcdf803dafdbd13069308e2bad2b89

# Copy installed packages (COPY runs as root → /opt/deps is world-readable)
COPY --from=backend-builder /home/nonroot/deps /opt/deps
ENV PYTHONPATH=/opt/deps
ENV PATH="/opt/deps/bin:$PATH"

WORKDIR /app

# Backend code
COPY *.py ./

# Built frontend from stage 1
COPY --from=frontend /app/static ./static

EXPOSE 8080

ENTRYPOINT ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
