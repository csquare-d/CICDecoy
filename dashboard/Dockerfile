# ── Stage 1: Build React frontend ────────────────────
FROM cgr.dev/chainguard/node:latest@sha256:7cd060aa046702da869311ee1e03489472f985498a810ccd2bd5d926215ce21c AS frontend

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY index.html vite.config.js ./
COPY src/ src/
RUN npm run build

# ── Stage 2: Install Python deps ────────────────────
FROM cgr.dev/chainguard/python:latest-dev@sha256:456e102a3d93ca410cc96fb697cb2f12e608a3cfe94daafb53006ef7bfc3958a AS backend-builder

WORKDIR /build
COPY requirements.txt ./
RUN pip install --no-cache-dir --target=/home/nonroot/deps -r requirements.txt

# ── Stage 3: Minimal runtime ────────────────────────
FROM cgr.dev/chainguard/python:latest@sha256:239da264373ca54bfbb56de061222d39bc67a5f4880fba71f3dac6da970b2dc0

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
