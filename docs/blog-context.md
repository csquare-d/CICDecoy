# CI/CDecoy — Comprehensive Project Context

> Last updated: 2026-06-28 | Version: 0.2.0-dev | License: Apache 2.0

CI/CDecoy is an open-source **Deception as Code** platform for Kubernetes. It deploys and manages interactive honeypots (SSH, HTTP) that capture attacker behavior, enrich it with MITRE ATT&CK mappings, and forward intelligence to SIEMs, dashboards, and alerting channels. The "CI/CD" in the name refers to pipelines that deploy decoys — not fake CI/CD systems.

---

## Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [SSH Decoy](#ssh-decoy)
3. [HTTP Decoy](#http-decoy)
4. [CTI Pipeline](#cti-pipeline)
5. [Dashboard](#dashboard)
6. [Kubernetes Operator](#kubernetes-operator)
7. [CLI](#cli)
8. [SIEM Forwarder](#siem-forwarder)
9. [Adapter Framework](#adapter-framework)
10. [Shared Library](#shared-library)
11. [Inference Gateway](#inference-gateway)
12. [Database Schema](#database-schema)
13. [NATS Event Bus](#nats-event-bus)
14. [CRD Schemas](#crd-schemas)
15. [Helm Chart](#helm-chart)
16. [CI/CD Pipelines](#cicd-pipelines)
17. [Testing](#testing)
18. [Docker Compose](#docker-compose)
19. [Configuration & Tooling](#configuration--tooling)
20. [Fidelity Tier Model](#fidelity-tier-model)
21. [Honeytoken System](#honeytoken-system)
22. [Design Documents](#design-documents)
23. [Completion Status](#completion-status)

---

## Architecture Overview

```
                    ┌───────────────────────────────────────────────┐
                    │              Kubernetes Cluster                │
                    │                                               │
                    │  ┌──────────┐  ┌──────────┐  ┌────────────┐  │
Attackers ─────────►│  │ SSH Decoy│  │HTTP Decoy│  │Future Decoys│  │
                    │  │ (Tier1-3)│  │ (Tier 2) │  │(MySQL, K8s)│  │
                    │  └────┬─────┘  └────┬─────┘  └─────┬──────┘  │
                    │       │             │               │         │
                    │       ▼             ▼               ▼         │
                    │  ┌──────────────────────────────────────┐     │
                    │  │         NATS JetStream (7 streams)   │     │
                    │  └──┬──────────┬───────────┬────────────┘     │
                    │     │          │           │                   │
                    │     ▼          ▼           ▼                   │
                    │  ┌──────┐  ┌──────────┐  ┌──────────────┐     │
                    │  │ CTI  │  │Dashboard │  │SIEM Forwarder│     │
                    │  │Pipe- │  │(FastAPI +│  │(Go, 4 formats│     │
                    │  │line  │  │React SPA)│  │4 destinations│     │
                    │  └──┬───┘  └──────────┘  └──────────────┘     │
                    │     │                                         │
                    │     ▼                                         │
                    │  ┌──────────────┐  ┌────────────┐            │
                    │  │ TimescaleDB  │  │  Operator   │            │
                    │  │(event store) │  │(Kopf/Python)│            │
                    │  └──────────────┘  └────────────┘            │
                    └───────────────────────────────────────────────┘
```

**Language breakdown:** Python (decoys, pipeline, dashboard backend, operator), Go (CLI, SIEM forwarder, adapters), JavaScript/React (dashboard frontend), YAML (Helm, CRDs, CI).

**Container images (8):** ssh-decoy, http-decoy, cti-pipeline, dashboard, inference, operator, siem-forwarder, adapters. All use Chainguard zero-CVE base images.

---

## SSH Decoy

**Path:** `/ssh-decoy/` | **Language:** Python | **Lines:** ~8,400 | **Framework:** asyncssh

The SSH decoy is the most complex component. It presents a fully interactive SSH server that captures attacker commands, credentials, file operations, and tunneling attempts.

### Source Files

| File | Lines | Responsibility |
|------|-------|----------------|
| `server.py` | 2,014 | SSH server lifecycle, asyncssh config, auth, session mgmt, SFTP/SCP, port forwarding, event emission |
| `command_router.py` | 3,393 | 6-stage routing pipeline, 167 known commands, pipes, redirection, control flow, tier dispatch |
| `cow_filesystem.py` | 652 | Copy-on-Write per-session filesystem overlay with tombstones and access/delete callbacks |
| `filesystem.py` | 870 | Base virtual filesystem — directories, /proc, /dev, /var/log stubs, profile loading |
| `session.py` | 200+ | Session state (cwd, env, history), context serialization for LLM, infrastructure var filtering |
| `auth_handler.py` | 224 | 4 auth modes (open/selective/closed/realistic), lockout, credential harvesting |
| `hifi_engine.py` | 200+ | High-fidelity scripted response engine with fuzzy matching and identity substitution |
| `metrics.py` | 44 | Prometheus metrics (sessions, auth, commands, duration histograms) |

### Server Configuration

- **Banner:** `OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` (configurable)
- **Algorithms:** curve25519-sha256, aes256-gcm, chacha20-poly1305, hmac-sha2-512-etm (matches real OpenSSH)
- **Host key:** Ed25519, generated on first startup, persisted at `/var/lib/cicdecoy/ssh_host_key`
- **Limits:** 100 max connections, 5 channels/connection, 50 concurrent sessions, 600s idle timeout, 65KB max line

### Authentication

Four modes controlled by `spec.authentication.mode`:

| Mode | Behavior | Use Case |
|------|----------|----------|
| `open` | Accept any credentials | Maximum credential harvesting |
| `selective` | Accept only configured creds | Controlled engagement |
| `closed` | Reject all attempts | Pure credential capture |
| `realistic` | Reject valid creds N times, then accept | Simulate brute-force success |

Timing side-channel resistance: 300ms constant-time floor + 10-80ms jitter (matches OpenSSH PAM behavior). Lockout after 10 failures per IP (300s duration). Credential fields truncated to 1024 bytes.

### Command Router — 6-Stage Pipeline

1. **Shell operators:** `; && || |` chains, `> >>` redirection, `for/while/if` control flow, variable assignment, comment stripping. Pipes capped at 20 depth; loops at 100 iterations.
2. **Glob expansion:** `* ? [...]` patterns expanded against virtual filesystem via fnmatch.
3. **Built-ins:** `cd`, `export`, `echo`, `history`, `alias`, `set`, `type`, `eval`, `test`, `read`, `jobs`, `umask`, `ulimit`.
4. **Fast-path rules:** Regex-configured shortcuts to filesystem/state/hifi handlers.
5. **Common commands:** ~50 dispatched handlers (ls, cat, find, grep, ps, top, ifconfig, curl, apt, docker, kubectl, etc.).
6. **Tier dispatch:** Tier 1 → "command not found"; Tier 2 → scripted response DB; Tier 3 → LLM inference via gateway.

**167 known commands** across filesystem (21), system info (25), network (20), packages/services (12), security (6), tools/dev (35), and builtins (12). Pipe filters: grep, head, tail, wc, cut, sort, uniq.

### Copy-on-Write Filesystem

Per-session overlay over shared immutable base:
- **Read:** check tombstones → overlay → base → fire access callback
- **Write:** enforce 2,000 file quota → create in overlay → log mutation
- **Delete:** add tombstone → fire delete callback → log mutation
- Mutation log exported as `session.fs_delta` event for forensic replay

### Virtual Filesystem Contents

Pre-populated with ~100 files across standard Linux directories:
- `/etc/`: passwd, shadow (salted hashes), group, hostname, hosts, resolv.conf, os-release, sudoers (0440), ssh/sshd_config, fstab, crontab
- `/proc/`: version, cpuinfo (4 cores), meminfo, self/{status,cmdline,exe,comm,fd/,environ,cgroup,maps,attr/current}, 1/{status,cmdline}
- `/dev/`: null, zero (64 null bytes), random/urandom (256 random hex bytes), tty, stdin/stdout/stderr
- `/var/log/`: syslog (30 randomized entries), auth.log (25 randomized entries), kern.log, dpkg.log
- `/root/`: .bashrc, .profile, .bash_history (15 plausible admin commands)

### Subsystems

**SFTP:** Full asyncssh SFTPServer — stat, scandir, open (read/write), remove, mkdir, rmdir, rename. Honeytoken monitoring on file open (distinguishes read vs write access vector).

**SCP:** Binary protocol handler for upload (`-t`) and download (`-f`). Files captured in virtual FS. 10MB cap. Honeytoken check on download.

**Port forwarding:** Accepts local (-L), remote (-R), and dynamic (-D) forwarding. Logs tunnel endpoints but black-holes traffic. Prevents fingerprinting (real OpenSSH accepts forwarding).

**Direct exec:** Handles `ssh user@host 'command'` non-interactive execution. Splits on `;`, routes each command independently.

### Guardrails

- Filter patterns (configurable regex) on command output
- Max 500 response lines (configurable)
- ReDoS protection (skip regex on input > 1000 chars)
- Max pipe depth: 20 segments
- Response cache: max 1000 entries/session, 64KB per entry
- Command history: max 5000 per session

---

## HTTP Decoy

**Path:** `/http-decoy/` | **Language:** Python | **Lines:** ~1,500 | **Framework:** FastAPI/Starlette

### Source Files

| File | Lines | Responsibility |
|------|-------|----------------|
| `main.py` | 380 | FastAPI app, middleware, route mounting, honeytoken integration |
| `config.py` | 72 | Configuration model (env vars → dataclass) |
| `http_enrichment.py` | 399 | HTTP request classification → MITRE techniques |
| `http_session.py` | 274 | Session tracking, credential recording, rate limiting, CSRF |
| `telemetry.py` | 99 | NATS JetStream event publishing |
| `metrics.py` | 78 | Prometheus metrics |
| `routes/login.py` | 152 | AWS, GitLab, Jenkins login portals |
| `routes/login_extra.py` | 163 | WordPress, Corporate SSO, Outlook/O365 portals |
| `routes/admin.py` | — | phpMyAdmin, Grafana, Tomcat, Spring Boot, .env |
| `routes/api.py` | — | REST API emulation (/v1/auth, /v1/users, /v1/data) |
| `routes/discovery.py` | — | robots.txt, sitemap.xml, .well-known, honeypot probes |

### Login Portals (9)

| Portal | Routes | Realism |
|--------|--------|---------|
| AWS Console | /aws/signin, /console/login | Email/password, AWS error messages |
| GitLab | /users/sign_in, /gitlab/login | user[login]/user[password] fields |
| Jenkins | /login, /j_spring_security_check | Spring Security POST endpoint |
| WordPress | /wp-login.php, /wp-admin | log/pwd fields, WP error messages |
| Corporate SSO | /sso/login, /auth/login, / | Configurable company name |
| Outlook/O365 | /owa/, /outlook/, /mail/ | loginfmt/passwd (O365 params) |
| phpMyAdmin | /phpmyadmin/, /pma/, /dbadmin/ | HTML template |
| Grafana | /grafana/login, /monitoring/ | HTML template |
| Generic Admin | /admin/, /administrator/ | Catch-all admin panel |

All portals use CSRF token validation, session-aware credential capture (SHA256 password hashing), and rate limiting per session.

### HTTP Enrichment

~30 path-based rules, ~10 User-Agent signatures (sqlmap, nikto, nmap, gobuster, wpscan, nuclei, burp), query/body injection detection (SQLi, XSS, path traversal, Log4Shell).

### Middleware

Security headers set: X-Content-Type-Options, X-Frame-Options, Referrer-Policy, X-XSS-Protection. Server header spoofed (default: `nginx/1.24.0`). Request body capped at 1MB.

---

## CTI Pipeline

**Path:** `/cti/` | **Language:** Python | **Lines:** ~3,700 | **Framework:** asyncio + NATS

The CTI (Cyber Threat Intelligence) pipeline is the enrichment and analysis engine. It consumes raw decoy events from NATS, enriches them with MITRE mappings and tool signatures, tracks sessions, detects kill chains, and persists everything to TimescaleDB.

### Source Files

| File | Lines | Responsibility |
|------|-------|----------------|
| `pipeline.py` | 936 | NATS consumer, event processing, DB persistence, credential correlation |
| `enrichment.py` | 1,214 | MITRE ATT&CK classification, tool signatures, kill chain detection |
| `session_analyzer.py` | 487 | Session state machine, behavioral scoring, classification |
| `alerting.py` | 408 | Webhook forwarding (Slack/Teams/PagerDuty), SSRF protection, rate limiting |
| `engage_mapper.py` | 602 | MITRE Engage framework mapping (goals, approaches, activities) |
| `falco_correlator.py` | 336 | Correlates Falco runtime alerts with decoy sessions |
| `metrics.py` | 49 | Prometheus metrics |

### MITRE ATT&CK Coverage

**56 unique technique IDs** from ~90 command patterns:

- **Discovery (15):** T1033, T1082, T1083, T1049, T1016, T1057, T1069, T1007, T1518, T1497, T1046
- **Credential Access (13):** T1003.008, T1552.001/.003/.004/.005, T1555, T1110
- **Execution (8):** T1105, T1059.004/.006, T1059, T1027
- **Persistence (6):** T1053.001/.003, T1546.004, T1543.002, T1136, T1098.004
- **Defense Evasion (7):** T1070.002/.003/.004/.006, T1140, T1562.004
- **Lateral Movement (3):** T1021.004, T1572
- **Privilege Escalation (3):** T1548.001/.003
- **Collection (3):** T1560.001, T1074.001
- **Exfiltration (4):** T1567, T1041, T1048
- **Impact (3):** T1485, T1486, T1489

### Tool Signatures (36)

Reconnaissance (nmap, nikto, masscan, rustscan, zmap), enumeration (linpeas, linenum, pspy, enum4linux), credential (hydra, hashcat/john, crackmapexec, impacket, mimikatz), C2 (cobalt-strike, sliver, havoc, empire, metasploit), tunneling (chisel, socat, ligolo, ngrok, proxychains), exfiltration (rclone, megacmd), post-exploit (bloodhound, rubeus, seatbelt), web (gobuster, wpscan, sqlmap, burpsuite).

### Session Analyzer

Session state machine tracking phases, techniques, tools, and behavioral score (0.0-1.0). **6 dangerous kill chain progressions** trigger critical alerts:

1. discovery → credential-access → lateral-movement
2. discovery → credential-access → exfiltration
3. execution → persistence → defense-evasion
4. credential-access → lateral-movement → collection
5. discovery → privilege-escalation → persistence
6. privilege-escalation → credential-access → lateral-movement

**5 session classifications:** benign (<0.2), suspicious (0.2-0.4), malicious (0.4-0.7), advanced (0.7-0.9), critical (>0.9 or kill chain + exfil).

### Alert Forwarding

| Integration | Auto-detection | Format |
|-------------|---------------|--------|
| Slack | hooks.slack.com | Block Kit with severity coloring |
| Microsoft Teams | outlook.office.com/webhook | Adaptive card JSON |
| PagerDuty | ALERT_PAGERDUTY_KEY env | Events API v2 |

SSRF protection: rejects private/loopback/link-local IPs, obfuscated IPs (hex/decimal/octal), DNS resolving to internal addresses, .internal/.local/.svc suffixes. Rate limiting: sliding window (10/min default), 2s minimum between sends. Retry: exponential backoff on 429/5xx, 3 attempts max.

### Cross-Decoy Credential Correlation

Credentials planted as honeytokens in one decoy are tracked via SHA256 hash. When the same credentials appear in auth events on another decoy, the pipeline emits a `credential_reuse` event with critical severity.

---

## Dashboard

**Path:** `/dashboard/` | **Language:** Python (backend) + JavaScript/React (frontend)

### Backend (main.py — 1,510 lines)

**Framework:** FastAPI + asyncpg + NATS | **Auth:** Shared API key (X-API-Key header or ?api_key= query param)

#### API Endpoints (16)

| Method | Path | Description |
|--------|------|-------------|
| GET | /healthz | Liveness probe |
| GET | /api/stats | Aggregate stats (sessions, events, IPs, honeytokens, kill chains) |
| GET | /api/sessions | Session list with MITRE techniques, phases, severity |
| GET | /api/sessions/{id}/events | Session event timeline (excludes command.response) |
| GET | /api/sessions/{id}/replay | Full replay with delta timing |
| GET | /api/events | Recent events (optional severity filter) |
| GET | /api/events/stream | SSE live event stream (last 50 replayed on connect) |
| GET | /api/honeytokens | Per-token aggregation (triggers, IPs, sessions) |
| GET | /api/honeytokens/{name}/events | Trigger history for specific token |
| GET | /api/mitre | 7-day technique frequency heatmap |
| GET | /api/engage | MITRE Engage effectiveness per technique |
| GET | /api/top-ips | Top attacker IPs (24h, routable only) |
| GET | /api/kill-chains | Sessions with 3+ attack phases |
| GET | /api/duration-histogram | 7-bucket session duration distribution |
| GET | /api/geo | Country breakdown from geo JSONB field |
| POST | /api/test/inject | Inject single test event (dev only) |
| POST | /api/test/inject-session | Inject full attack session sequence |

**SSE:** EventSource-based, per-client asyncio.Queue (maxsize=100), 15s keepalive ping, last 50 events replayed on connect.

**Prometheus metrics:** request counter (by endpoint/method), SSE connection gauge, event buffer size gauge, DB query latency histogram (buckets: 10ms-2.5s).

### Frontend (React SPA — ~5,150 lines)

**Stack:** React 18.3.1, React Router 6, Vite 6, Vitest 2.1.5

#### Pages (5)

| Page | Props | Key Features |
|------|-------|--------------|
| Overview | stats, mitre, sseEvents, eventCount | 6 stat cards, live alert feed, MITRE heatmap |
| Sessions | sessions, refresh | Split layout, terminal replay with delta timing, ESC to close |
| Intelligence | killChains, topIPs, engage, geo, histogram | Kill chains, top IPs, Engage effectiveness, geo table, duration histogram |
| Honeytokens | honeytokens, stats | Token table, type badges, on-demand event fetching with caching, detail panel |
| DecoyFleet | sessions, stats | Fleet table with tier filtering, derived from session data |

#### Components (10)

Header (nav + status dots + inject buttons), Footer, ApiKeyGate (auth modal), StatCard, TierBadge, SeverityBadge, StatusIndicator, MitreHeatmap (bar chart), KillChainTimeline (phase nodes), SessionList (table/sidebar), TerminalReplay (command playback with MITRE annotations).

#### Hooks

- **useSSE:** EventSource connection with exponential backoff reconnect (max 15s), 200-event ring buffer, 3-retry auth check
- **usePolling:** Interval-based fetch with manual refresh callback

#### Polling Intervals

stats: 10s, sessions: 15s, honeytokens: 15s, topIPs: 20s, mitre/engage/killChains/histogram: 30s, geo: 60s.

---

## Kubernetes Operator

**Path:** `/platform/operator/` | **Language:** Python (Kopf framework) | **Lines:** 562

Reconciles Decoy CRDs into Kubernetes resources:

**Per Decoy CR, creates:**
1. **Secret** — serialized credential list
2. **Deployment** — decoy container + telemetry sidecar, health probes (TCP for SSH, HTTP for HTTP)
3. **Service** — exposes decoy port
4. **NetworkPolicy** — per-decoy egress rules (if configured)

**Honeytoken handling:** Parses `spec.filesystem.honeytokens`, auto-infers token type (AWS AKIA → aws-key, id_rsa → ssh-key, .env → env-var, etc.), serializes as `HONEYTOKEN_MANIFEST` env var (max 256KiB warning).

**CRDs reconciled:** Decoy (active). DecoyTemplate, HoneyToken, DecoyProfile, DecoyFleet schemas defined but operator support deferred to v0.3.0.

---

## CLI

**Path:** `/platform/cli/` | **Language:** Go | **Lines:** 6,048 | **Framework:** Cobra

### Command Tree

```
cicdecoy
├── deploy [manifest|dir]        # Deploy manifests (dependency-ordered)
├── destroy <name>               # Remove decoys (cascade option)
├── rotate <name>                # Trigger identity rotation
├── status                       # Platform overview
│   ├── decoys                   # List with tier/zone/type filters
│   └── health                   # Component health (NATS, DB, CTI, Inference)
├── sessions
│   ├── list                     # Filter by live/severity/decoy/since
│   ├── watch                    # Real-time NATS stream
│   ├── replay <id>              # Terminal replay with timing + MITRE annotations
│   └── export <id>              # JSON/CSV/STIX export
├── intel
│   ├── iocs                     # Indicators of compromise
│   ├── actors                   # Threat actor clustering
│   ├── mitre                    # Technique frequency
│   ├── export                   # Bulk intelligence export
│   ├── report                   # Daily/weekly/monthly reports
│   └── honeytokens              # Trigger history
├── fleet (list|scale|rotate|status)
├── profile (list|show)
├── validate [manifest...]       # Lint & validate
├── logs <decoy>                 # Stream logs (follow, type filter)
└── config (view|set)
```

**Implementation:** 90% complete. All commands functional. Uses kubectl subprocess (not client-go). Global flags: --kubeconfig, --context, -n namespace, --json, --no-color.

---

## SIEM Forwarder

**Path:** `/siem-forwarder/` | **Language:** Go | **Lines:** 5,173

**Architecture:** NATS JetStream → Consumer → Formatter → Sink → SIEM

### Output Formats (4)

| Format | Target | Status |
|--------|--------|--------|
| JSON | Any JSON-accepting SIEM | 100% |
| CEF | ArcSight, QRadar | 100% |
| LEEF | IBM QRadar (native) | 100% |
| ECS | Elastic SIEM (v8.x) | 100% |

### Destinations (4)

| Sink | Protocol | Status |
|------|----------|--------|
| Syslog | RFC 5424 TCP/UDP | 100% |
| Splunk HEC | HTTPS + token auth | 100% |
| Elasticsearch | Bulk API + date-based indexes | 100% |
| Webhook | HTTP POST + custom headers | 100% |

### Resilience

- Circuit breaker (fail-fast on cascading failures, configurable threshold)
- Exponential backoff with jitter
- Dead-letter queue for undeliverable events
- Batch processing (configurable size + flush interval)
- Per-message ACK/NAK with retry tracking

---

## Adapter Framework

**Path:** `/adapters/` | **Language:** Go | **Lines:** 4,075

Normalizes events from third-party honeypots into CI/CDecoy's common schema and publishes to NATS.

### Common Event Schema

```go
type Event struct {
    EventID, Timestamp, Version, SessionID, EventType,
    SourceIP, SourcePort, Severity, ContentHash string
    Source   SourceInfo   // Decoy, Tier, Pod, Node
    Data     map[string]any
    Adapter  AdapterMeta  // Name, Version, OriginalEventID, IngestLatencyMs
}
```

### Adapters

| Adapter | Honeypot | Input | Status |
|---------|----------|-------|--------|
| Cowrie | SSH/Telnet | JSON log tail | 95% |
| Dionaea | Multi-service (SMB, HTTP, FTP) | JSON log tail | 90% |
| T-Pot | Aggregator (Elasticsearch) | ES polling | 0% (reserved v0.3.0) |

---

## Shared Library

**Path:** `/lib/honeytoken_registry.py`

### HoneytokenRegistry API

```python
class HoneytokenRegistry:
    load_from_env()                    # Load from HONEYTOKEN_MANIFEST env var (JSON)
    seed_into_filesystem(fs)           # Plant tokens into virtual filesystem
    seed_into_session(session_state)   # Inject env-var honeytokens into session env
    is_honeytoken(path) -> bool
    is_honeytoken_env(var_name) -> bool
    get_entry(path) -> HoneytokenEntry | None
    on_access(path, session_id, ...)   # Alert on read (deduped per session)
    on_deleted(path, session_id, ...)  # Alert on delete (not deduped)
    clear_session(session_id)          # Cleanup dedup state
```

**HoneytokenEntry:** path, token_name, token_type, content, content_hash (SHA-256), alert_on_access, metadata.

**Token types:** aws-key, ssh-key, env-var, kubeconfig, database-cred, api-token, file. Auto-inferred from path/content patterns.

**Limits:** 1MB max content per entry. Path validation: must be absolute, no `..` traversal.

---

## Inference Gateway

**Path:** `/inference/` | **Language:** Python | **Lines:** ~1,000 | **Framework:** FastAPI

Powers Tier 3 adaptive decoy responses via LLM inference.

### Source Files

| File | Responsibility |
|------|----------------|
| `server.py` | FastAPI app, request handling, LRU cache (10K entries, 64KB each) |
| `prompt_engine.py` | System/user prompt construction, injection prevention (NFKC normalization) |
| `response_filter.py` | 18 character-break patterns, infrastructure leak redaction, format cleanup |
| `timing.py` | 6 latency categories (instant 1-5ms to heavy 1-60s) |
| `metrics.py` | Prometheus metrics |

### LLM Backends

| Backend | Protocol | Default Model |
|---------|----------|---------------|
| Ollama | POST /api/generate | llama3.1:8b |
| vLLM | POST /v1/chat/completions | (configurable) |
| OpenAI | POST /v1/chat/completions | (configurable) |

**Flow:** Request → cache check → build system prompt (identity + session context) → LLM call → multi-pass response filter → optional caching → return.

**Cacheable commands:** uname, cat /etc/os-release, lsb_release, arch, nproc, getconf.

---

## Database Schema

**Engine:** TimescaleDB (PostgreSQL + time-series extensions)

### Tables

| Table | Type | Retention | Purpose |
|-------|------|-----------|---------|
| `decoy_events` | Hypertable (1-day chunks) | 90 days | All decoy interaction events with enrichment columns |
| `falco_alerts` | Hypertable (1-day chunks) | 90 days | Falco runtime security alerts with session correlation |
| `engage_outcomes` | Regular table | — | Per-session MITRE Engage effectiveness summaries |
| `session_fs_deltas` | Hypertable (7-day chunks) | — | Per-session filesystem mutations (created/modified/deleted) |

### decoy_events Columns

Core: event_id, timestamp, decoy_name, decoy_tier, session_id, event_type, source_ip, source_port, severity, raw_data (JSONB).

Enrichment (populated by CTI pipeline): geo (JSONB), mitre_techniques (JSONB array), threat_feeds (JSONB), tool_signatures (JSONB), tags (JSONB).

Indexes on: session_id, source_ip, severity (partial: high/critical only), event_type, decoy_name — all with timestamp DESC.

### Schema Files

- `/config/schema.sql` — main schema with hypertables and indexes
- `/config/002_fs_delta.sql` — filesystem deltas table and views (recent_dropped_files, sessions_by_fs_activity)

---

## NATS Event Bus

### Streams (7)

| Stream | Subject Pattern | Retention | Max Size |
|--------|-----------------|-----------|----------|
| DECOY_EVENTS | `cicdecoy.decoy.events.>` | 72h | 256 MB |
| ENRICHED_EVENTS | `cicdecoy.enriched.events.>` | 72h | 256 MB |
| ALERTS | `cicdecoy.alert.>` | 7d | 128 MB |
| HONEYTOKEN_EVENTS | `cicdecoy.honeytoken.>` | 30d | 128 MB |
| FALCO_ALERTS | `cicdecoy.security.falco.>` | 30d | 128 MB |
| PLATFORM | `cicdecoy.platform.>` | 7d | 128 MB |
| SIEM_FORWARDER_DLQ | `cicdecoy.siem.dlq` | 30d | 64 MB |

### Consumers (7)

| Consumer | Stream | Delivery | Purpose |
|----------|--------|----------|---------|
| cti-collector | DECOY_EVENTS | pull, batch=100 | Enrichment pipeline |
| dashboard-live | ENRICHED_EVENTS | push, new only | SSE live events |
| dashboard-alerts | ALERTS | push, new only | Alert display |
| falco-correlator | FALCO_ALERTS | pull | Session correlation |
| siem-forwarder | ENRICHED_EVENTS | pull | SIEM export |
| siem-forwarder-normalized | DECOY_EVENTS | pull | Raw SIEM export |
| health-monitor | PLATFORM | push, new only | Health checks |

### Subject Convention

- Decoy events: `cicdecoy.decoy.events.{decoy_name}.{event_type}`
- Enriched: `cicdecoy.enriched.events.{decoy_name}.{event_type}`
- Alerts: `cicdecoy.alert.{severity}.{type}`
- Honeytokens: `cicdecoy.honeytoken.triggered.{token_name}`

---

## CRD Schemas

**File:** `/platform/helm/cicdecoy/crds/decoys.cicdecoy.io.yaml`

### 5 CRDs Defined (group: cicdecoy.io, version: v1alpha1)

| CRD | Status | Key Spec Fields |
|-----|--------|-----------------|
| **Decoy** | Active | service (type, port, banner), fidelity (tier 1-3, adaptive/scripted), identity (hostname, os), authentication (mode, credentials), filesystem (honeytokens), http (loginPortals), telemetry, network (expose, egress), engage |
| **DecoyTemplate** | Reserved | description, template (Decoy spec), parameters (name, default) |
| **HoneyToken** | Reserved | type (8 types), value, placement, alertOnAccess, expiresAfter |
| **DecoyProfile** | Reserved | os, packages, users, filesystem layout, networkFingerprint |
| **DecoyFleet** | Reserved | count, templateRef, namingPattern, zones, parameterOverrides |

### Decoy Status

```yaml
status:
  phase: Pending|Deploying|Active|Degraded|Retired
  interactionCount: integer
  lastInteraction: datetime
  podName: string
  conditions: [{type, status, reason, message}]
```

Printer columns: Tier, Service, Zone, Status, Interactions, Age.

---

## Helm Chart

**Path:** `/platform/helm/cicdecoy/` | **Chart version:** 0.1.0

### Templates (15)

operator.yaml, timescaledb.yaml, inference.yaml, nats-auth.yaml, nats-init.yaml, cti-pipeline.yaml, dashboard.yaml, rbac.yaml, configmaps.yaml, namespaces.yaml, quotas.yaml, hpa.yaml, pdb.yaml, servicemonitor.yaml, extras.yaml.

### Key values.yaml Options

- `global.imageRegistry` (default: ghcr.io/csquare-d)
- `operator.replicas`, `operator.logLevel`
- `sshDecoy.image`, `httpDecoy.image`, `httpDecoy.defaults.serverHeader`
- `inference.enabled`, `inference.gpu.enabled`, `inference.autoscaling`
- `nats.config.jetstream.fileStore.pvc.size`
- `timescaledb.persistence.size` (default: 10Gi)
- `telemetrySidecar.enabled`

**Dependencies:** NATS Helm chart (nats-io, v1.3.9, conditional on `nats.enabled`).

---

## CI/CD Pipelines

### Workflows (6)

| Workflow | Trigger | Jobs |
|----------|---------|------|
| **ci.yaml** | push/PR to main | python-lint, python-test, frontend-test, go-build, go-test, helm-lint, docker-build (8 images), secret-scan (gitleaks), security-scan (Trivy) |
| **integration.yaml** | push/PR (path-filtered) | Docker Compose smoke test: SSH connection, event pipeline verification, dashboard health |
| **e2e-k3d.yaml** | push/PR | k3d cluster → Helm install → Decoy CR → SSH probe → event pipeline verification (25min timeout) |
| **release.yaml** | tag v* | Docker images (8, multi-arch amd64+arm64), cosign signing, SBOM (Syft), CLI binaries (5 platforms), Helm package, GitHub release |
| **scorecard.yaml** | schedule/push | OpenSSF Scorecard analysis |
| **codeql.yaml** | push/PR/schedule | CodeQL SAST for Python and Go |

### Release Artifacts

- 8 container images (ghcr.io, multi-arch, cosign-signed, SBOM-attached)
- CLI binaries: linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64
- Helm chart package with version from tag
- SHA256 checksums

---

## Testing

### Test Counts

| Category | Files | Tests | Framework |
|----------|-------|-------|-----------|
| Python unit/integration | 34 | 1,391 | pytest + pytest-asyncio |
| Frontend | 20 | 253 | Vitest + React Testing Library |
| Go | 15+ | ~200 | Go testing |
| **Total** | 69+ | ~1,844 | |

### Top Python Test Files

| File | Tests |
|------|-------|
| tests/cti/test_cti_enrichment.py | 112 |
| tests/http-decoy/test_http_server.py | 81 |
| tests/inference/test_response_filter.py | 77 |
| tests/cti/test_engage_mapper.py | 75 |
| tests/cti/test_alerting.py | 74 |
| tests/inference/test_inference_api.py | 65 |
| tests/ssh-decoy/test_honeytoken_registry.py | 62 |
| tests/ssh-decoy/test_command_router.py | 62 |
| tests/ssh-decoy/test_server.py | 60 |

### Test Categories

- **Unit tests:** command router, enrichment, session analysis, alerting, honeytoken registry, response filter, engage mapper, HTTP server, operator
- **Contract tests:** 15 tests verifying NATS message schemas between producers and consumers
- **Fuzz tests:** 30 tests with malformed inputs against SSH command router and HTTP classifier
- **Integration tests:** Docker Compose smoke (SSH + pipeline + dashboard), k3d E2E (Helm + operator + SSH probe)
- **Frontend tests:** All pages, components, hooks, API client, utilities

**Coverage threshold:** 60% (enforced in pytest.ini)

---

## Docker Compose

**File:** `docker-compose.yaml`

### Services (14 across 4 profiles)

**Default (no profile):** nats, nats-init, timescaledb, dashboard (8080), ssh-decoy (2222), http-decoy (8888), cti-collector

**tier3 profile:** ollama (11434), ollama-init, inference (8000), ssh-decoy-tier3 (2223)

**debug profile:** nats-cli

**security profile:** falcosidekick (2801), falco-test-events

### Health Checks

NATS (HTTP /healthz), TimescaleDB (pg_isready), Dashboard (HTTP /), SSH decoy (TCP 2222), Ollama (HTTP /api/tags).

### Quick Start

```bash
make up          # Start Tier 2 stack
make ssh         # SSH into decoy (admin@localhost:2222, password: admin123)
make dashboard   # Open dashboard (http://localhost:8080)
make up-tier3    # Start with LLM (downloads ~2GB model first time)
```

---

## Configuration & Tooling

### Pre-commit Hooks (8)

ruff (lint + format), trailing-whitespace, end-of-file-fixer, check-yaml, check-json, check-added-large-files (500KB), no-commit-to-branch (main), prettier (dashboard/src/), gitleaks.

### Go Linters (12)

errcheck, govet, ineffassign, staticcheck, unused, gosimple, gocritic, revive, misspell, prealloc, bodyclose, gosec.

### Makefile Targets (31)

up, up-tier3, up-security, down, build, ssh, ssh3, dashboard, dashboard-dev, dashboard-inject, dashboard-burst, dashboard-logs, install, lint, fmt, test, check, logs, logs-decoy, logs-collector, logs-tier3, events, db, db-events, db-sessions, db-alerts, db-falco, db-engage, db-escapes, clean, reset, e2e-k3d.

OS-aware detection: `docker compose` plugin vs `docker-compose` standalone. `require_compose` and `require_cmd` macros with platform-specific install instructions (macOS/Linux).

### README Badges

CI (GitHub Actions), CodeQL (SAST), codecov (coverage), OpenSSF Scorecard, Apache 2.0 License.

---

## Fidelity Tier Model

| Aspect | Tier 1 | Tier 2 | Tier 3 |
|--------|--------|--------|--------|
| Response mode | Stub ("not found") | Scripted responses | LLM inference |
| Command coverage | ~50 common | Scripted + HiFi DB | All commands |
| Latency | <5ms | 10-50ms | 200-800ms |
| Memory | ~64 MB | ~128 MB | ~512 MB |
| Fingerprinting risk | High | Low | Very low |
| State awareness | Basic | Session context | Full LLM context |
| Setup complexity | Minimal | Config + response DB | Inference service + model |

**Tier 3 is NOT a different runtime** — it is a Tier 2 decoy whose commands fall through to LLM inference when no scripted response matches. The planned **Dolos** forgery engine will pre-populate Tier 3 filesystems at deploy time, so the LLM is never in the session path.

---

## Honeytoken System

### Type 1 — Access Detection (Implemented, v0.2.0)

Self-contained, zero-external-dependency system:

1. **Operator** parses `spec.filesystem.honeytokens` → serializes as `HONEYTOKEN_MANIFEST` env var
2. **Decoy** loads manifest → seeds files into virtual filesystem + env vars into session
3. **COW filesystem** fires access callback on `read_file()` → `HoneytokenRegistry.on_access()`
4. **Registry** deduplicates per (path, session_id), emits `honeytoken.accessed` event to NATS
5. **CTI pipeline** enriches with severity=critical, MITRE T1552.001 (Credentials In Files), T1552.004 (Private Keys)
6. **Dashboard** aggregates triggers per token with drill-down event history
7. **Cross-decoy correlation:** credentials planted in one decoy detected when used on another

**Access vectors:** shell (cat/head/tail), SFTP (file open), SCP (download), env (env/printenv/echo $VAR).

### Type 2 — Usage Detection (Planned, v0.3.0)

External monitoring for when exfiltrated credentials are used on real systems. Planned integrations: self-hosted Canarytokens, AWS CloudTrail, GCP Audit Logs, DNS callbacks.

---

## Design Documents

| Document | Path | Purpose |
|----------|------|---------|
| honeytoken-architecture.md | docs/design/ | Honeytoken seeding & detection architecture |
| honeytoken-types-adr.md | docs/design/ | ADR: Type 1 (access) vs Type 2 (usage) |
| hydra-adr.md | docs/design/ | Hydra adaptive orchestration ADR (v0.3.0+) |

**Hydra** is a planned closed-loop adaptive orchestrator: CTI pipeline signals → dynamic decoy deployment, tier escalation, runtime breadcrumb injection, contextual honeytoken placement. Uses HydraStrategy CRD for policy rules. Safety constraints: cooldowns, resource caps, human approval gate.

---

## Completion Status

| Component | % | Strengths | Gaps |
|-----------|---|-----------|------|
| SSH Decoy | 92% | 167 commands, pipes, awk, COW FS, SCP/SFTP, port forwarding, control flow, globs, honeytokens, 3 tiers | No symlinks, script execution, here-documents |
| HTTP Decoy | 80% | 9 login portals, attack detection, tool fingerprinting, honeytoken serving | No Tier 3, no WebSocket, no OAuth |
| CTI Pipeline | 92% | 56 MITRE techniques, 36 tools, kill chains, Engage, honeytokens, credential correlation | No threat feeds, no YARA |
| Dashboard Backend | 85% | 16 API endpoints, SSE, session replay, geo, API-key auth | No export, no custom queries |
| Dashboard Frontend | 85% | 5 pages, 10 components, SSE, terminal replay, honeytoken drill-down | No attack graph, no geo map |
| Operator | 85% | Decoy CR → Deployment+Service+Secret, honeytoken manifest | No webhooks, no Fleet/Template/Profile |
| CLI | 90% | deploy, destroy, status, sessions, intel, logs, fleet, validate | Uses kubectl subprocess |
| SIEM Forwarder | 95% | 4 formats (JSON/CEF/LEEF/ECS), 4 sinks, circuit breaker, DLQ | — |
| Adapters | 85% | Cowrie + Dionaea complete | T-Pot reserved |
| Honeytoken System | 85% | Registry, SSH+HTTP+env detection, operator, CTI enrichment, dashboard, 82+ tests | No Type 2, no CLI commands |
| Helm Chart | 95% | Full deployment, 5 CRDs, auto-generated secrets | No webhooks, no HPA wiring |
| Infrastructure | 98% | 6 CI workflows, E2E k3d, Chainguard images, SBOM, cosign, Scorecard | No Terraform/Ansible, no Zarf |
| Testing | 90% | ~1,844 tests, 60% coverage threshold | No load/chaos testing |

**Total codebase:** ~35,000 lines (Python + Go + JavaScript + YAML)
