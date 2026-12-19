# CI/CDecoy v0.2.0 - Operational Readiness

**Deception as Code for Kubernetes**

CI/CDecoy is an open-source platform that lets security teams define, version, and deploy cyber deception assets - honeypots, honeytokens, and decoy services - through GitOps workflows on Kubernetes. Every attacker interaction is captured, enriched with MITRE ATT&CK context, and output as structured threat intelligence.

v0.2.0 makes CI/CDecoy usable for real SOC teams. Alerts reach operators where they already look. Honeytokens detect credential theft across decoy boundaries. Threat intelligence feeds turn raw connections into attributed campaigns. SIEM integrations cover the major platforms. And the supply chain is hardened end to end.

## Highlights

- **Alerting & Notifications** - Alerts now reach Slack (Block Kit), Microsoft Teams (MessageCard), email (SMTP), PagerDuty (Events API v2), and any HTTP endpoint (generic webhook). Routing rules let operators direct C2 detections to PagerDuty while credential stuffing goes to Slack.

- **Honeytokens (Type 1)** - Plant canary credentials, SSH keys, API tokens, and `.env` files inside decoys. Access triggers critical-severity alerts with MITRE T1552 mapping. Cross-decoy credential correlation detects when stolen credentials from one decoy are used to authenticate on another.

- **Threat Intelligence Feeds** - Enrich attacker IPs with GreyNoise (scanner vs. targeted), abuse.ch (known malware infrastructure), AlienVault OTX (campaign context), and Shodan (exposed services). Cached locally with configurable TTL. Cross-session IOC correlation surfaces repeat visitors and campaign patterns.

- **SIEM Export Maturity** - Ship events to Splunk HEC, Elasticsearch Data Streams, Microsoft Sentinel, Datadog, syslog, and webhooks. Formats: JSON, CEF, LEEF, and ECS. Circuit breaker with exponential backoff, dead-letter queue, event filtering, and HMAC-SHA256 request signing.

- **Supply Chain Hardening** - Chainguard zero-CVE base images, Trivy container scanning, CodeQL SAST, Gitleaks secret scanning, pip-audit, golangci-lint, SBOM generation (Syft), Cosign artifact signing (Sigstore keyless), OpenSSF Scorecard, and all dependencies pinned to digests/SHAs.

- **Air-Gapped Deployment** - Full [Zarf](https://zarf.dev) package bundles all container images, Helm charts, and CRDs into a single deployable archive for classified networks, shipboard systems, and disconnected environments.

## What's New Since v0.1.0

### Alerting & Notifications

| Integration | Description |
|---|---|
| Slack | Block Kit formatted alerts with severity, source IP, decoy name, MITRE technique, and command context |
| Microsoft Teams | MessageCard formatting for Teams channels |
| Email (SMTP) | Configurable recipients and per-severity throttling |
| PagerDuty | Events API v2 triggers with severity mapping |
| Generic Webhook | POST alert JSON to any URL - SOAR, ticketing, Lambda/Cloud Functions |
| Routing Rules | Filter by severity, event type, and decoy name using glob patterns |

### Honeytokens - Type 1 (Access Detection)

- **HoneytokenRegistry** - decoy-agnostic shared library handling type inference, filesystem seeding, access dedup, and event emission
- **SSH decoy integration** - `read_file()` callback on the COW filesystem fires `honeytoken.accessed` events on shell, SFTP, and SCP access
- **HTTP decoy integration** - `/.env`, `/config.php`, `/wp-config.php`, `/backup.sql` routes serve canary content when configured
- **Environment variable honeytokens** - inject canary credentials as env vars visible to attackers running `env` or `printenv`
- **Cross-decoy credential correlation** - detect when credentials stolen from one decoy are used on another
- **Operator support** - `spec.filesystem.honeytokens` in Decoy CRD, serialized as `HONEYTOKEN_MANIFEST` env var
- **CTI enrichment** - severity=critical, MITRE T1552.001 (Credentials In Files), T1552.004 (Private Keys)
- **Dashboard page** - trigger history, per-token drill-down, stat cards, and detail panel
- **CLI commands** - `cicdecoy honeytoken place`, `list`, `triggers`

### Threat Intelligence Feeds

| Feed | Enrichment |
|---|---|
| GreyNoise | RIOT/NOISE classification - distinguish mass scanners from targeted operators |
| abuse.ch | URLhaus, ThreatFox, Feodo Tracker - known malware infrastructure |
| AlienVault OTX | Related campaigns, threat actors, malware families |
| Shodan | Reverse IP lookup - exposed services, OS fingerprints, hosting provider |
| Feed Cache | In-memory LRU + TimescaleDB persistence with per-feed configurable TTL |
| IOC Correlation | Cross-session tracking of IPs, credentials, and tools across decoys |

### SIEM Export

| Feature | Description |
|---|---|
| Splunk HEC | Batch chunking, configurable batch size, retryable error classification |
| Elasticsearch | Native Data Streams with ILM policy templates and index template management |
| Microsoft Sentinel | Azure Monitor Data Collector API integration |
| Datadog | Native Logs integration with multi-region support |
| LEEF | Complete IBM QRadar LEEF formatter |
| ECS | Complete Elastic Common Schema formatter |
| Event Filtering | Forward only specific event types, severities, or decoy names |
| Circuit Breaker | Exponential backoff with Prometheus metrics |
| Webhook Signing | HMAC-SHA256 request signatures |

### SSH Decoy - Fidelity Improvements

- **301 command responses** (up from 193) - `lsblk`, `df -h`, `free -m`, `ss -tlnp`, `journalctl`, `timedatectl`, `ip route`, and many more
- **MITRE ATT&CK coverage** increased from 77% to 90.6% (48/53 relevant Linux techniques)
- **/proc filesystem** - `cpuinfo`, `meminfo`, `version`, `loadavg`, `uptime`, `mounts`, `/proc/self/*`
- **/dev entries** - `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random`
- **Sudo realism** - `sudo -i`, `sudo -s`, `sudo -l`, `sudo -u <user>`, `sudo -v`, `sudo -k`, plus simulated sudoers timeout
- **Shell features** - brace expansion (`{1..5}`, `{a,b,c}`), glob matching (`ls *.txt`), `time`, `seq`, `diff`
- **SSH environment** - 11 new variables: `SSH_CLIENT`, `SSH_CONNECTION`, `SSH_TTY`, `HISTFILE`, `HISTSIZE`, and more

### HTTP Decoy - Improvements

- Security headers on all responses (CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy)
- X-Powered-By spoofing per portal (e.g., `PHP/7.4.33` for WordPress)
- nginx-style 500 error page with global exception handler
- CORS preflight responses with proper `Access-Control-Allow-*` headers
- HTTP attack classification wired into CTI pipeline with 9 MITRE mappings

### Dashboard - Analyst Workflow

- **Session triage** - status workflow (new/in-progress/reviewed/escalated) with filter buttons
- **Kill chain timeline** - ATT&CK Flow Builder-style visualization with fan-in/fan-out parallel nodes, vertical/horizontal layout toggle, zoom controls, and STIX 2.1 / ATT&CK Flow Builder export
- **Session duration histogram** - 5-bucket bar chart with average/median stats
- **Geo visualization** - country-frequency table with session counts, unique IPs, and average duration
- **Healthcheck filtering** - Docker/K8s probe traffic excluded from stats and event feed
- **API-key authentication** - all `/api/*` routes gated with `X-API-Key` header
- **JetStream durable subscription** - SSE event stream survives dashboard restarts

### Testing & Quality

- **~1,200 tests** across the platform: 885 Python, 131 Go, 265 Frontend (Vitest), 82 honeytoken, 15 contract, 30 fuzz
- **E2E Kubernetes smoke test** - k3d cluster, Helm install, operator reconciliation, SSH probe, full pipeline verification
- **Docker Compose integration test** - full stack smoke test with SSH connection, pipeline, and dashboard health check
- **Contract tests** - NATS message schema validation between producers and consumers
- **Fuzz testing** - SSH command router and HTTP request classifier with malformed inputs

### Supply Chain Security

| Control | Implementation |
|---|---|
| Base Images | Chainguard distroless (zero CVE OS layer) for all Python and Go services |
| Container Scanning | Trivy scanning all 8 container images in CI |
| SAST | CodeQL for Python and Go on every PR |
| Secret Scanning | Gitleaks pre-commit hooks and CI checks |
| Dependency Audit | pip-audit for all Python services |
| Go Linting | golangci-lint (errcheck, staticcheck, gosec, gocritic, revive, misspell) |
| Frontend | Prettier formatting with CI enforcement |
| SBOM | Syft SBOM generation for all container images in release workflow |
| Artifact Signing | Cosign keyless signing with GitHub OIDC (Sigstore) |
| Scorecard | OpenSSF Scorecard automated assessment |
| Dependency Pinning | All GitHub Actions pinned to commit SHAs, Dockerfiles pinned to digests |

### Packaging & Deployment

- **Zarf package** - single deployable archive for air-gapped environments (classified networks, shipboard, forward-deployed infrastructure)
- **Docker Compose** - `docker compose up --build` for local development, zero configuration required
- **Helm chart** - NATS subchart, RBAC, PodDisruptionBudgets, auto-generated secrets, GHCR defaults

## Platform Components

| Component | Description |
|---|---|
| SSH Decoy | Full SSH honeypot: authentication, interactive shell, 300+ commands, SFTP/SCP, copy-on-write filesystem, port forwarding, session recording, three fidelity tiers |
| HTTP Decoy | Login portal honeypot with 8 themes (corporate, AWS, GitLab, WordPress, Jenkins, Outlook, phpMyAdmin, Grafana), credential capture, attack classification |
| Kubernetes Operator | Reconciles Decoy CRDs into pods, services, and secrets. Credential generation, honeytoken manifest injection, NATS wiring, status reporting |
| CTI Pipeline | NATS JetStream subscriber, MITRE ATT&CK enrichment (70+ techniques, 48 tools), behavioral scoring, kill chain reconstruction, threat feed integration, honeytoken correlation |
| Dashboard | React frontend + FastAPI backend. Live SSE event feed, session replay, MITRE heatmap, Engage mapping, kill chain timeline, honeytoken page, triage workflow, REST API |
| SIEM Forwarder | Go service exporting to Splunk, Elasticsearch, Sentinel, Datadog, syslog, webhooks. JSON, CEF, LEEF, ECS formats. DLQ, circuit breaker, event filtering |
| CLI | `cicdecoy` command-line tool: deploy, destroy, sessions, intel, validate, logs, honeytoken management |
| Inference Gateway | Shared LLM gateway for Tier 3 adaptive responses. Ollama, OpenAI-compatible APIs, local model hosting |
| Adapters | Integration layer for third-party honeypots (Cowrie, Dionaea) |

## Quick Start

**Local development** (no Kubernetes required):

```bash
git clone https://github.com/csquare-d/CICDecoy.git
cd CICDecoy
docker compose up --build

# In another terminal:
ssh admin@localhost -p 2222  # password: admin123
# Open http://localhost:8080 for the dashboard
```

**With Tier 3 LLM support** (100% local, no API key):

```bash
docker compose --profile tier3 up --build
ssh admin@localhost -p 2223  # password: admin123
# First run pulls ~2GB model, subsequent starts are instant
```

**Kubernetes** (Helm):

```bash
helm repo add nats https://nats-io.github.io/k8s/helm/charts/
helm dependency build platform/helm/cicdecoy
helm install cicdecoy platform/helm/cicdecoy -n cicdecoy-system --create-namespace
```

## Migration from v0.1.0

- `values.yaml` no longer sets `timescaledb.auth.password`. Users who relied on the former `cicdecoy`/`cicdecoy` default must either pre-create a Secret and set `timescaledb.auth.existingSecret`, or set `timescaledb.auth.password` explicitly. Fresh installs get a chart-generated 24-character random password preserved across upgrades.
- Per-component `image.repository` / `image.tag` values default to empty strings and fall back to `global.imageRegistry` + the chart `appVersion`. Explicit `--set <component>.image.tag=dev` overrides continue to work.
- The dashboard now requires an API key. Set `DASHBOARD_API_KEY` in your environment or `.env` file. Without it, the backend generates an ephemeral key and prints it to the container logs.

## Known Limitations

- Operator does not yet support webhook validation for Decoy CRDs
- No multi-user RBAC on the dashboard (single shared API key)
- Honeytoken system is Type 1 only (access detection inside decoys). Type 2 (external usage detection via Canarytokens/CloudTrail) is planned for v0.3.0
- Additional decoy types (MySQL, PostgreSQL, Kubernetes API, SMB) are on the roadmap for v0.3.0
- Multi-node cluster deployment guide and Elastic Stack exemplar deployment are planned

See the [ROADMAP](ROADMAP.md) for the full plan.

## Release Assets

| Asset | Description |
|---|---|
| `cicdecoy-linux-amd64` | CLI binary (Linux x86_64) |
| `cicdecoy-linux-arm64` | CLI binary (Linux ARM64) |
| `cicdecoy-darwin-amd64` | CLI binary (macOS Intel) |
| `cicdecoy-darwin-arm64` | CLI binary (macOS Apple Silicon) |
| `cicdecoy-windows-amd64.exe` | CLI binary (Windows x86_64) |
| `cicdecoy-*.tgz` | Helm chart package |
| `checksums.txt` | SHA-256 checksums for all assets |

**Container images** (GHCR):

```
ghcr.io/csquare-d/cicdecoy-ssh:0.2.0
ghcr.io/csquare-d/cicdecoy-cti-pipeline:0.2.0
ghcr.io/csquare-d/cicdecoy-dashboard:0.2.0
ghcr.io/csquare-d/cicdecoy-operator:0.2.0
ghcr.io/csquare-d/cicdecoy-inference:0.2.0
ghcr.io/csquare-d/cicdecoy-siem-forwarder:0.2.0
ghcr.io/csquare-d/cicdecoy-http-decoy:0.2.0
ghcr.io/csquare-d/cicdecoy-adapters:0.2.0
```

## Links

- Website: [cicdecoy.systems](https://cicdecoy.systems/)
- Documentation: [README](../README.md)
- Roadmap: [ROADMAP.md](ROADMAP.md)
- Changelog: [CHANGELOG.md](../CHANGELOG.md)
- Full Changelog: [v0.1.0...v0.2.0](https://github.com/csquare-d/CICDecoy/compare/v0.1.0...v0.2.0)
- License: Apache 2.0
