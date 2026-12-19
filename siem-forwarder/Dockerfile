# CI/CDecoy — SIEM Forwarder
# Multi-stage build: compile in Go builder, run in Chainguard static.
# Final image has zero CVE OS layer.

FROM cgr.dev/chainguard/go:latest@sha256:b1a98d21d651e3dd0befbb97d467ead2854309e6abba271d6d71af303cc6fea1 AS builder

WORKDIR /build
COPY . .
RUN go mod tidy && go mod download
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -o /siem-forwarder .

# ── Runtime ─────────────────────────────────────────
FROM cgr.dev/chainguard/static:latest@sha256:9616212efb30553fb3426d2ce6dc82ff0c0199b209052683a76401331b654b80

COPY --from=builder /siem-forwarder /siem-forwarder

ENTRYPOINT ["/siem-forwarder"]
