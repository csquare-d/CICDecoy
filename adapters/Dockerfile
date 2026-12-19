# CI/CDecoy Adapter — Multi-stage build
FROM cgr.dev/chainguard/go:latest@sha256:b1a98d21d651e3dd0befbb97d467ead2854309e6abba271d6d71af303cc6fea1 AS builder

WORKDIR /src
COPY . .
RUN go mod tidy && go mod download
RUN CGO_ENABLED=0 GOOS=linux go build -o /adapter ./cmd/adapter

# ── Runtime ────────────────────────────────────────────
FROM cgr.dev/chainguard/static:latest@sha256:9616212efb30553fb3426d2ce6dc82ff0c0199b209052683a76401331b654b80

COPY --from=builder /adapter /usr/local/bin/adapter

ENTRYPOINT ["adapter"]
