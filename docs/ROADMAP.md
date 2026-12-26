# CI/CDecoy Roadmap

> Last updated: 2026-08-19 | Current version: 0.2.0

This document describes the planned development trajectory for CI/CDecoy. It is organized into versioned milestones with clear goals, scope, and priorities. Items marked with a checkbox indicate completion status.

For the current state of the project, see [CHANGELOG.md](../CHANGELOG.md).

---

## v0.2.0 — Operational Readiness

**Goal:** Make CI/CDecoy usable for real SOC teams by wiring alerts to where operators actually look, activating the honeytoken subsystem, and hardening CI/CD.

**Target:** Q3 2026

### Alerting & Notifications

The NATS alert stream (`cicdecoy.alert.>`) produces high-quality alerts today (kill chain, C2 detection, dangerous progressions, high behavioral score). They just don't go anywhere operators will see them.

- [x] **Slack integration** — Block Kit formatted alerts to configurable Slack channels via incoming webhooks. Includes severity, source IP, decoy name, MITRE technique, and command.
- [x] **Microsoft Teams integration** — MessageCard formatting for Teams channels.
- [x] **Email alerts** — SMTP-based delivery for critical/high severity events. Configurable recipients and throttling.
- [x] **PagerDuty integration** — Events API v2 triggers for critical alerts with severity mapping.
- [x] **Generic webhook** — POST alert JSON to any URL, enabling custom integrations (SOAR, ticketing, Lambda/Cloud Functions).
- [x] **Alert routing rules** — configure which alert types go to which channels (e.g., C2 -> PagerDuty, credential stuffing -> Slack).

### Honeytokens — Type 1 (Access Detection)

Self-contained, zero-external-dependency honeytoken system. See [honeytoken-architecture.md](design/honeytoken-architecture.md) and [honeytoken-types-adr.md](design/honeytoken-types-adr.md).

- [x] **Shared HoneytokenRegistry** — decoy-agnostic registry in `lib/` loaded from `HONEYTOKEN_MANIFEST` env var. Handles type inference, filesystem seeding, access dedup, and event emission.
- [x] **SSH decoy integration** — `read_file()` access callback on the COW filesystem. Fires `honeytoken.accessed` events on shell, SFTP, and SCP access vectors.
- [x] **HTTP decoy integration** — `/.env`, `/config.php`, `/wp-config.php`, `/backup.sql` routes serve canary content when honeytokens are configured.
- [x] **Operator support** — parses `spec.filesystem.honeytokens` from Decoy CRD, serializes as `HONEYTOKEN_MANIFEST` env var with inferred token type.
- [x] **CTI enrichment** — honeytoken events get severity=critical, MITRE T1552.001 (Credentials In Files), T1552.004 (Private Keys) for SSH keys.
- [x] **Cross-decoy credential correlation** — CTI pipeline detects when credentials planted as honeytokens in one decoy are used to authenticate on another decoy.
- [x] **Dashboard honeytoken page** — trigger history, per-token drill-down with event fetching. Backend aggregation + detail endpoints, React frontend with stat cards, token table, and detail panel.
- [x] **Environment variable honeytokens** — inject canary credentials as env vars visible to attackers who run `env` or `printenv`. Monitored via `_check_env_honeytoken_access` in SSH decoy.
- [x] **CLI honeytoken commands** — `cicdecoy honeytoken place`, `cicdecoy honeytoken list`, `cicdecoy honeytoken triggers`.

### Threat Intelligence Feeds

IP reputation and known-bad indicators transform honeypot data from "someone connected" to "a known Cobalt Strike operator connected."

- [x] **GreyNoise integration** — enrich source IPs with GreyNoise RIOT/NOISE classification. Distinguish scanners from targeted attacks.
- [x] **abuse.ch integration** — check IPs and hashes against abuse.ch threat feeds (URLhaus, ThreatFox, Feodo Tracker).
- [x] **AlienVault OTX integration** — pull IOC context (related campaigns, threat actors, malware families).
- [x] **Shodan integration** — reverse-lookup attacker IPs for exposed services, OS fingerprints, and hosting provider.
- [x] **Feed caching layer** — local cache with TTL to avoid rate limits and reduce latency. Configurable per-feed.
- [x] **Cross-session IOC correlation** — detect the same tool, credential, or IP across multiple sessions. Surface repeat visitors and campaign patterns.

### SIEM Export Maturity

- [x] **Splunk HEC retry & batching** — configurable batch size, exponential backoff on 5xx failures, dead-letter queue for undeliverable events.
- [x] **Elastic Data Streams** — native Elasticsearch data stream support with ILM policy templates and index template management.
- [x] **LEEF format completion** — finish the declared-but-incomplete LEEF formatter in the SIEM forwarder.
- [x] **ECS format completion** — finish the declared-but-incomplete Elastic Common Schema formatter.
- [x] **Microsoft Sentinel** — direct integration via Azure Monitor Data Collector API.
- [x] **Datadog** — native Datadog log integration.
- [x] **Event filtering** — configurable filters so operators can forward only specific event types or severity levels.
- [x] **SIEM circuit breaker** — exponential backoff and circuit breaker pattern for failing SIEM endpoints.
- [x] **Webhook request signing** — HMAC-SHA256 signatures for webhook output sink.

### SSH Decoy — Fidelity Improvements (Small)

These are quick wins that reduce the risk of an attacker detecting the honeypot.

- [x] **Expand command coverage to 300+ responses** — attackers running `lsblk`, `df -h`, `free -m`, `ss -tlnp`, `journalctl`, `timedatectl`, `ip route` get empty output, which is an immediate fingerprint. (#1)
- [x] **Increase MITRE enrichment coverage to 85%+** — currently 77% (41/53 relevant Linux techniques). Add T1048 (Exfiltration), T1071 (Application Layer Protocol), T1027 (Obfuscated Files), T1059.004 (Unix Shell), T1547.006 (Kernel Modules). (#5)
- [x] **Add /dev/null, /dev/zero, /dev/urandom, /dev/random** — attackers commonly reference these; now populated in virtual filesystem.
- [x] **Add /proc/self directory** — with cmdline, environ, maps stubs. Every containerized attacker expects this.
- [x] **Add missing SSH environment variables** — SSH_CLIENT, SSH_CONNECTION, SSH_TTY, HISTFILE, HISTSIZE, EDITOR, COLUMNS, LINES.
- [x] **Improve sudo realism** — support `sudo -i` (interactive root shell), `sudo -u user` (user switching), and respect a simulated sudoers timeout.
- [x] **Add /etc/sudoers stub** — realistic Ubuntu sudoers with 0440 permissions.
- [x] **Brace expansion** — `echo {1..5}` should expand to `1 2 3 4 5`, not output the literal string.
- [x] **Glob pattern matching** — `ls *.txt` matches files in the virtual filesystem via fnmatch.
- [x] **Add `time` command** — wraps command execution with real/user/sys timing output.
- [x] **Add `seq` command** — sequence generation with 3 forms (end, start end, start step end), 10K safety cap.
- [x] **Add `diff` command** — basic unified diff between two files.

### HTTP Decoy — Small Improvements

- [x] **Add security headers** — X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Content-Security-Policy on all responses.
- [x] **Add X-Powered-By spoofing** — configurable per portal (e.g., PHP/7.4.33 for WordPress, Express for Node apps).
- [x] **Add 500 Internal Server Error page** — nginx-style HTML 500 page with global exception handler.
- [x] **CORS preflight responses** — return proper Access-Control-Allow-* headers on OPTIONS requests.
- [x] **Wire HTTP enrichment into pipeline** — HTTP request classifier exists but isn't integrated with the CTI pipeline event flow.

### Dashboard — Analyst Workflow

- [x] **Filter healthcheck noise** — Docker/Kubernetes healthcheck connections from 127.0.0.1 pollute top attacker IPs, session counts, and the live event feed. Add query-level filtering. (#11)
- [x] **Session triage workflow** — add triage status to sessions (new/in-progress/reviewed) so analysts can track review progress. Filter buttons on the Sessions page. (#9)
- [x] **Session duration histogram** — 5 buckets with bar chart, average/median stats. Backend + frontend complete in Intelligence page. (#7)
- [x] **Kill chain timeline visualization** — horizontal bar chart showing attack phases in chronological order for sessions with 3+ tactics. Color-coded by tactic. (#6)
- [x] **Geo visualization for source IPs** — country-frequency table with session counts, unique IPs, and average duration. Backend + frontend complete in Intelligence page. (#8)

### Testing & Quality

- [x] **Go test coverage** — unit tests for CLI (48 tests), SIEM forwarder (33 tests), and adapter framework (50 tests).
- [x] **React component tests** — Vitest with React Testing Library for dashboard components (48 tests across 11 components).
- [x] **Honeytoken test suite** — 64 tests covering registry, enrichment, credential correlation, HTTP routes, and operator integration.
- [x] **E2E Kubernetes smoke test** — k3d cluster, Helm install, operator reconciliation, SSH probe, event pipeline verification.
- [x] **Docker Compose integration test** — full stack smoke test with SSH connection, pipeline, and dashboard health check.
- [x] **Contract tests** — 15 tests verifying NATS message schemas between producers (decoys) and consumers (pipeline, dashboard, forwarder).
- [x] **Fuzz testing** — 30 tests fuzzing SSH command router and HTTP request classifier with malformed inputs.

### Supply Chain Security

- [x] **Chainguard base images** — all Python and Go services use zero-CVE Chainguard images.
- [x] **Trivy container scanning** — all 8 container images scanned for CVEs in CI.
- [x] **CodeQL SAST** — static analysis for Go and Python in every PR.
- [x] **Gitleaks secret scanning** — pre-commit and CI checks for leaked secrets.
- [x] **pip-audit** — dependency vulnerability scanning for all Python services.
- [x] **golangci-lint** — comprehensive Go linting (errcheck, staticcheck, gosec, gocritic, revive, misspell).
- [x] **Prettier** — frontend code formatting with CI enforcement.
- [x] **SBOM generation** — Syft SBOM generation in release workflow for all container images.
- [x] **Cosign artifact signing** — Sigstore cosign keyless signing with GitHub OIDC in release workflow.
- [x] **OpenSSF Scorecard** — automated supply chain security posture assessment via scorecard.yaml workflow.

### Packaging & Deployment

- [x] **Zarf package** — package CI/CDecoy as a [Zarf](https://zarf.dev) bundle for air-gapped, disconnected, intermittent, and low-bandwidth (DDIL) environments. Includes all container images, Helm charts, and CRDs in a single deployable archive. Target environments: classified networks, shipboard systems, forward-deployed infrastructure, and any Kubernetes cluster without internet access.
- [ ] **Multi-node cluster deployment guide** — end-to-end guide for deploying CI/CDecoy across a multi-node Kubernetes cluster as a realistic deception network:
  - **Architecture:** single control plane node running the CTI pipeline, dashboard, NATS, and TimescaleDB; worker nodes dedicated to hosting decoys across different network segments.
  - **Node placement via taints/tolerations:** taint decoy nodes (e.g., `cicdecoy.io/role=decoy:NoSchedule`) so only decoy pods schedule there. Helm values for `tolerations` and `nodeSelector`/`nodeAffinity` on decoy Deployments.
  - **Multi-IP decoys with Multus CNI:** use [Multus](https://github.com/k8snetworkplumbingwg/multus-cni) to attach additional network interfaces to decoy pods, allowing a single decoy to listen on multiple IPs across VLANs. Includes NetworkAttachmentDefinition examples for macvlan and ipvlan.
  - **Node IP mode:** simpler alternative where decoys use `hostNetwork: true` or `NodePort` services to appear on the node's real IP, blending into the existing network topology.
  - **Example topologies:** DMZ honeypot cluster, internal lateral-movement trap network, multi-VLAN sensor grid.
- [ ] **Elastic Stack exemplar deployment** — reference deployment that runs CI/CDecoy without the built-in dashboard, forwarding all event data to an external Elastic Stack (Elasticsearch + Kibana). Demonstrates that CI/CDecoy's value is in the decoys and pipeline, not the UI -- operators can plug into whatever tools their SOC already uses. Includes:
  - **Docker Compose overlay** (`docker-compose.elastic.yaml`) that adds Elasticsearch, Kibana, and configures the SIEM forwarder with `SIEM_TYPE=elastic` and Data Streams enabled. Dashboard service disabled.
  - **Kibana saved objects** — pre-built index pattern, dashboard, and visualizations for CI/CDecoy events: session timeline, severity breakdown, MITRE technique heatmap, top attacker IPs, honeytoken trigger log.
  - **Filebeat/Logstash alternative** — optional config for environments that ingest via Filebeat or Logstash instead of the direct Elasticsearch sink. Includes sample pipeline configs.
  - **Splunk equivalent** — matching Splunk app with saved searches, dashboards, and HEC configuration for teams running Splunk instead of Elastic.
  - **Documentation** — step-by-step guide: deploy CI/CDecoy core (decoys + pipeline + NATS + TimescaleDB), configure SIEM forwarder, import Kibana objects, verify events flow end-to-end. No CI/CDecoy dashboard required.

---

## v0.3.0 — Protocol Expansion & Adaptive Deception

**Goal:** Expand beyond SSH and HTTP to cover the protocols attackers encounter most in enterprise and cloud environments. Introduce adaptive deception orchestration and external honeytoken monitoring.

**Target:** Q4 2026

### Honeytokens — Type 2 (Usage Detection)

Detect when exfiltrated credentials are used on real external systems. See [honeytoken-types-adr.md](design/honeytoken-types-adr.md).

Type 1 (v0.2.0) detects access *inside* decoys. Type 2 closes the loop: when an attacker exfiltrates a credential from a decoy and uses it on a *real* system, CI/CDecoy should know about it. [Thinkst Canary](https://canary.tools/) and the open-source [Canarytokens](https://canarytokens.org/) project are the proven, battle-tested standard for this, CI/CDecoy should integrate with them rather than reinvent token monitoring.

#### Thinkst Canarytokens Integration

Thinkst's Canarytokens (both the hosted service at canarytokens.org and self-hosted deployments) support 15+ token types that CI/CDecoy can leverage. The integration model: CI/CDecoy creates tokens via the Canarytokens API at deploy time, plants them inside decoys, and receives webhook callbacks when tokens are triggered externally.

- [ ] **Canarytokens factory client:** Python client for the Canarytokens API (`/api/v1/canarytoken/create`). Supports both the free hosted service (canarytokens.org) and self-hosted instances. Authenticates via auth token. Creates tokens programmatically and stores the resulting canarytoken ID in the HoneyToken CR status for lifecycle tracking.
- [ ] **Supported Canarytoken types:**
  - **AWS keys:** Canarytokens generates a real-looking `AKIA...` key pair that triggers on any AWS API call. Planted in `.aws/credentials` inside decoys. The gold standard for cloud credential honeytokens.
  - **DNS tokens:** unique FQDN that alerts on DNS resolution. Embedded in config files, `/etc/hosts` references, or `.ssh/config` hostnames. Detects when attackers resolve internal hostnames from external networks.
  - **Web bug / HTTP token:** unique URL that alerts on HTTP GET. Embedded in `.env` files as webhook URLs, README links, or API endpoint references.
  - **Cloned website token:** alerts when a web page is loaded from an unexpected domain. Useful for detecting decoy dashboard cloning.
  - **MS Word/Excel document:** Office documents with embedded canary that trigger on open. Planted in decoy filesystems as "confidential" reports or financial data.
  - **PDF token:** PDF documents that phone home on open. Planted as invoices, contracts, or compliance documents.
  - **Kubeconfig token:** canary kubeconfig file that triggers when `kubectl` attempts to use it. Planted in `~/.kube/config` inside decoys.
  - **WireGuard token** VPN config that triggers on connection attempt.
  - **Custom exe/binary** Windows executable that triggers on run.
  - **MySQL dump token** SQL dump file with embedded trigger.
  - **Slack API token** fake Slack token that triggers on API call attempt.
- [ ] **Webhook receiver** `POST /api/webhook/canarytoken` endpoint on the CTI pipeline. Validates incoming Thinkst webhooks via HMAC-SHA256 signature or shared secret. Parses the Canarytokens payload (source IP, user-agent, token memo, geographic info) and emits a `honeytoken.external_trigger` event to NATS with critical severity.
- [ ] **Token-to-session correlation** — when a Canarytoken fires, the webhook payload includes the token memo (which CI/CDecoy sets to `{decoy_name}:{session_id}:{path}` at creation time). The correlation engine resolves this back to the original decoy, session, and attacker IP that accessed the file. This closes the attribution loop: "attacker 203.0.113.42 stole `.aws/credentials` from ssh-prod-01 at 14:32, then used those credentials from 198.51.100.7 at 15:17."
- [ ] **Auto-provisioning at deploy time** — when the operator reconciles a Decoy CR with `spec.filesystem.honeytokens[].externalMonitor: canarytokens`, it calls the factory client to create the token, injects the returned content (real-looking credential) into the honeytoken manifest, and stores the canarytoken ID in the HoneyToken CR status for later cleanup/rotation.
- [ ] **Token lifecycle management** — delete Canarytokens when the parent Decoy CR is deleted (finalizer). Rotate tokens on schedule or post-trigger. Track token state (active/triggered/expired/rotated) in HoneyToken CR status.
- [ ] **Dashboard integration** — Type 2 trigger events appear on the Honeytokens page alongside Type 1 events, with a distinct badge ("EXTERNAL TRIGGER" vs "FILE ACCESS"). External triggers show the source IP that *used* the credential (not the attacker who *stole* it), plus the correlation chain linking back to the original theft.

#### Cloud Provider Integrations

- [ ] **`externalMonitor` CRD field** — add to `HoneyToken` CRD spec for configuring external monitoring providers. Supports `provider: canarytokens | aws-cloudtrail | gcp-audit-log | azure-sentinel`. Provider-specific config (API endpoint, auth token, region) in a referenced Secret.
- [ ] **AWS CloudTrail integration** — EventBridge rule template for zero-permission IAM canary credentials. When an attacker uses exfiltrated AWS keys, CloudTrail logs the API call, EventBridge matches the canary access key ID, and a Lambda/SNS notification hits CI/CDecoy's webhook receiver. Terraform module provided.
- [ ] **GCP Audit Log integration** — service account key honeytokens with Cloud Logging sink → Pub/Sub → CI/CDecoy webhook. Triggers when the attacker uses the stolen service account key on any GCP API.
- [ ] **Azure Sentinel integration** — Azure AD application credential honeytokens. Azure Monitor alert rule → Logic App → CI/CDecoy webhook when the credential is used.

#### Token Engine

- [ ] **Per-session unique tokens** — template engine for `{{session_id}}`, `{{timestamp}}`, `{{client_ip}}`, `{{decoy_name}}` placeholders in token content. Each attacker session gets a unique credential, enabling precise attribution when the credential appears externally.
- [ ] **Token rotation** — automatic credential rotation on schedule or post-trigger. Re-provisions via Canarytokens API, updates the decoy's honeytoken manifest, and rolls the deployment.
- [ ] **Correlation engine** — match external trigger (Canarytoken webhook, CloudTrail event, GCP audit log) to original placement, session, and attacker. Persists correlation chain to TimescaleDB for timeline reconstruction.

### Revised Fidelity Model

The original three-tier model (Beacon / Scripted / Adaptive) needs refinement. What was called "Tier 3" conflated two distinct concepts: LLM-enhanced content generation and dedicated deception infrastructure. These are now separate tiers.

| Tier | Name | Runtime | Content | Infrastructure | Use Case |
|------|------|---------|---------|----------------|----------|
| **1** | **Beacon** | Port listener only | None | Single container | Wide coverage, low cost. Credential capture and connection logging. |
| **2** | **Scripted** | Scripted command responses | Static response database | Single container | Interactive engagement. 300+ commands, pipes, filesystem, SFTP/SCP. |
| **2+** | **Enhanced** | Scripted (same as Tier 2) | Dolos-generated at deploy time | Single container + init | Tier 2 runtime with a lived-in environment. LLM generates artifacts before the decoy accepts connections. |
| **3** | **Deception Environment** | Real software | Dolos-generated + real data | Dedicated VPC / namespace | An entire fake network of real services. Bastion hosts, databases, web apps, CI/CD, Kubernetes clusters. Everything real, everything instrumented, everything sandboxed. |

**Tier 2+ (Enhanced)** is a Tier 2 decoy that Dolos has enriched. Same scripted shell, same container, same resource footprint — but the filesystem contains realistic bash history, credential files, code projects, and config files that make it look lived-in. The LLM runs once at deploy time and never again.

**Tier 3 (Deception Environment)** is dedicated deception infrastructure. Not a single honeypot with better responses — an entire isolated network that an attacker can navigate, explore, and believe is real. Think a full VPC of fake resources. The attacker SSHes into a bastion, finds database credentials in `.env`, connects to a real PostgreSQL instance with real tables, finds a kubeconfig, pivots to a real (sandboxed) Kubernetes API, and every step produces intelligence. The deception is in the placement and monitoring, not the emulation — the software is real, the network is fake. The deception mesh coordinates the whole environment so the attacker experiences a coherent network.

Much of the work described below builds toward Tier 3, but Tier 2+ is the nearer-term milestone and delivers significant fidelity improvement with minimal infrastructure overhead.

### Dolos — Forgery Engine (Powers Tier 2+)

*In Greek mythology, Dolos was Prometheus's apprentice. When Prometheus sculpted Aletheia (Truth) from clay, Dolos attempted to forge an identical copy. He ran out of clay for the feet, but the duplicate was otherwise so perfect it was nearly indistinguishable from the original — and that copy became Pseudologos, Falsehood.*

Dolos is CI/CDecoy's content generation engine. It transforms a Tier 2 decoy into a Tier 2+ by pre-populating its filesystem with realistic, internally-consistent artifacts at deploy time. The attacker never talks to an LLM. They explore the same scripted shell, but the environment looks lived-in because Dolos filled it.

**Why deploy-time generation, not runtime LLM:**
- No latency fingerprint — every command responds at Tier 2 speed
- No prompt injection surface — the LLM is not in the session path
- Consistency — the filesystem is pre-generated and self-referencing
- Testable — operators can inspect, version, and diff what Dolos generated before deploying
- Deterministic — same seed produces same filesystem, reproducible for forensics

**What Dolos generates at deploy time:**

- [ ] **Patterns of life** — realistic `.bash_history` with plausible command sequences (package installs, git operations, Docker builds, SSH sessions to internal hosts). Cron job output in `/var/log/`. Systemd service files. Recent `apt` install logs. `pip freeze` output matching the decoy's persona.
- [ ] **Home directory artifacts** — code projects with git history, `README.md` files, `Makefile`, `docker-compose.yaml`, `.gitconfig`, `.vimrc`, `.ssh/config`, `Downloads/` with plausible filenames, `.local/share/` app data.
- [ ] **Credential artifacts** — realistic AWS credentials, SSH key pairs, database connection strings, API tokens, kubeconfig files. Valid structure and formatting, but zero-permission or non-functional. Each is a tracked honeytoken.
- [ ] **Application state** — log files that look recent, database dumps with realistic schemas, config files with internal hostnames, `.env` files with plausible service URLs.
- [ ] **Profile-driven content** — Dolos reads the decoy's identity profile (company name, domain, OS, users) and generates content that matches the persona. A "fintech startup" decoy gets Stripe keys and PostgreSQL dumps; a "government contractor" gets PIV certificates and LDAP configs.
- [ ] **Breadcrumb weaving** — automatically plant cross-references between decoys. SSH decoy's `.bash_history` contains `ssh deploy@{http-decoy-hostname}`. HTTP decoy's `/config.json` contains database credentials for the MySQL decoy. Each breadcrumb is a tracked honeytoken.
- [ ] **Unique-per-deployment generation** — every `helm install` produces a fresh set of fake credentials, hostnames, and file contents. No two deployments share the same canary material, enabling precise attribution when credentials appear in the wild.
- [ ] **Validation engine** — verify that generated content passes format checks (AWS key structure, valid JSON/YAML, syntactically correct SQL) without being usable on real services.

**Dolos implementation:**

- [ ] **Dolos CLI / init container** — runs at deploy time (Helm hook or init container). Reads the decoy profile, calls the inference gateway, writes the generated filesystem to a ConfigMap or PVC that the decoy pod mounts.
- [ ] **LLM backend** — uses the existing inference gateway (Ollama, local models). No API keys required. The LLM generates content offline — before the decoy accepts connections.
- [ ] **Template library** — pre-built prompt templates for each content type (bash_history, git repo, Docker project, etc.). Operators can add custom templates.
- [ ] **Content cache** — cache generated content per profile so re-deploys don't re-generate unless the profile changes. Store in PVC or ConfigMap.
- [ ] **Guardrail filter** — scan generated content for patterns that reveal the deception (mentions of "honeypot", "decoy", "cicdecoy", model-specific phrases). Strip before deployment.

**Tier 3 — Deception Environment infrastructure:**

CI/CDecoy's role in Tier 3 is not building databases and web applications — that software already exists. The role is encoding the domain knowledge of what a convincing deception environment looks like for a specific type of organization and making it deployable in one command. The hard part of deception at scale is not infrastructure. It's knowing what services a fake defense contractor network should have, what data the database should contain, what the user accounts look like, and what an attacker expects to find. That's expertise most organizations don't have. CI/CDecoy packages that expertise as deployable profiles.

**Core infrastructure (persona-agnostic):**

- [ ] **Deception environment provisioner** — deploy an isolated network of real services from a profile. Each resource is real software running on VMs, cloud instances, or containers. Networking between them works. Credentials found on one host authenticate to another. Provisioned via Terraform (cloud), Ansible (bare metal/VM), or docker-compose (local/lab). One command to deploy, one command to tear down.
- [ ] **Isolation and containment framework** — network policies, egress firewalls, seccomp profiles, and resource limits that ensure the deception environment cannot reach production systems. All outbound connection attempts are logged as intelligence (C2 callbacks, exfiltration attempts, lateral movement probes). The environment is real software in a cage.
- [ ] **Full-take monitoring** — every network packet, every file write, every process execution, every database query within the deception environment is captured and fed to the CTI pipeline. The monitoring is invisible to the attacker because it's at the infrastructure layer, not the application layer.
- [ ] **Snapshot, capture, and reset** — after attacker engagement, snapshot the full state (files modified, data accessed, queries run, tools dropped, processes spawned), emit the diff as intelligence, and reset to baseline. Dropped malware is captured for analysis. The environment is reusable.
- [ ] **Application component catalog** — pre-built, instrumented deployments of common applications (PostgreSQL, MySQL, MongoDB, WordPress, GitLab, Jenkins, Grafana, Jira, Confluence, internal wikis, CI/CD dashboards, Kubernetes API). Each runs real software. Dolos populates it with persona-appropriate content. Persona profiles compose from this catalog.

**Persona profiles — reference architectures:**

Each profile is a complete blueprint for a deception environment targeting a specific organization type. It defines the network topology, application stack, data schemas, user accounts, credential distribution, honeytoken placement, and expected attacker behavior. Shipped as a Terraform module + Dolos content profile + Ansible playbooks (or cloud-native equivalents). The operator doesn't need to know what a convincing target environment looks like from an attacker's perspective — the profile encodes that expertise.

- [ ] **SaaS company** — Internal tooling network: GitLab with repositories and CI pipelines, PostgreSQL with a multi-tenant customer database (Dolos-generated), Grafana with application dashboards, Slack webhook endpoints, AWS credentials in `.env` files, Kubernetes cluster with microservices. Attacker expectation: lateral movement from compromised developer workstation to production data. Breadcrumbs lead from code repos to database credentials to customer PII.
- [ ] **Small defense contractor (DIB)** — Classified-adjacent network: CUI file shares with realistic ITAR-marked documents (Dolos-generated), VPN concentrator decoy, Active Directory stub with security clearance groups, Jenkins CI building firmware images, SFTP server with engineering drawings. Attacker expectation: APT targeting intellectual property and classified material. Breadcrumbs lead from engineering workstations to file shares to export-controlled data.
- [ ] **Financial services** — Trading floor support network: Bloomberg terminal stubs, FIX protocol endpoints, PostgreSQL with transaction ledger schemas (Dolos-generated), SWIFT message archives, internal compliance portals, HSM key management stubs. Attacker expectation: access to transaction systems, wire transfer capabilities, and customer financial data. Breadcrumbs lead from trader workstations to payment systems.
- [ ] **Critical infrastructure operator** — OT/IT convergence network: historian database with SCADA telemetry (Dolos-generated), HMI web interface stubs, engineering workstations with PLC programming tools, VPN bridge between IT and OT segments, Modbus/DNP3 protocol endpoints. Attacker expectation: access to industrial control systems. Breadcrumbs lead from IT network through VPN to OT assets.
- [ ] **DIB manufacturer** — Manufacturing network: MES (Manufacturing Execution System) database with production schedules, CAD file server with engineering drawings (Dolos-generated), ERP system stubs, quality control databases, supplier portal with procurement data. Attacker expectation: supply chain intelligence and manufacturing IP. Breadcrumbs lead from business network to manufacturing systems.
- [ ] **Small hospital / healthcare org** — Clinical network: Epic/Cerner-style EHR database stubs with HL7 FHIR endpoints, PACS imaging server stubs, pharmacy management system, Active Directory with clinical role groups, VPN for remote physicians. Dolos generates realistic (but entirely synthetic) patient records, lab results, and clinical notes. Attacker expectation: PHI exfiltration and ransomware deployment. Breadcrumbs lead from administrative workstations to clinical systems to patient data.
- [ ] **Government agency** — Administrative network: SharePoint/Confluence with policy documents, LDAP directory with organizational hierarchy, email gateway stubs, PKI/CAC authentication endpoints, classified network boundary markers. Dolos generates realistic inter-office communications and policy documents. Attacker expectation: espionage and persistent access. Breadcrumbs lead from public-facing services to internal administrative systems.
- [ ] **Cloud-native startup** — AWS/GCP-centric environment: IAM roles and policies, S3 buckets with application data, Lambda functions, RDS instances, ECS/EKS workloads, Terraform state files, GitHub Actions CI/CD. All running in a sandboxed cloud account or simulated locally. Dolos generates realistic cloud resource configurations and application logs. Attacker expectation: cloud credential theft and privilege escalation.
- [ ] **Custom persona builder** — for organizations that don't match a standard profile, provide a guided framework: define your critical assets, describe your network topology, and CI/CDecoy generates a deception environment profile. Partially automated via D2KB advisor, partially manual configuration.

**Deployment scales:**

Each profile ships at multiple scales. Same design at every scale — same credential chains, same breadcrumb paths, same attacker experience. The difference is how many services run and how much compute they consume.

| Scale | Compute | What's running | Use case |
|-------|---------|----------------|----------|
| **XS** | 1 VM / 2 vCPU / 4GB | Bastion + 1 app + 1 database | Lab, training, proof of concept |
| **S** | 2-3 VMs / 8 vCPU / 16GB | Bastion + web app + database + file share | Small team, single subnet |
| **M** | 4-6 VMs / 16 vCPU / 32GB | DMZ + internal + data tier. Multiple apps, multiple credential chains | Production deployment, segmented network |
| **L** | 8-12 VMs / 32 vCPU / 64GB | Full network: DMZ, internal services, data tier, CI/CD, management. Multiple lateral movement paths | Dedicated deception program |
| **XL** | 12+ VMs / 48+ vCPU / 96GB+ | Multi-segment: OT/IT boundary, cloud hybrid, or multi-site topology | Advanced operations, multi-zone |

The goal is not reproducing a large enterprise. A well-designed S deployment is convincing enough that an attacker spends time exploring and generating intelligence rather than immediately recognizing it as fake.

**Tier 3 in a Box:**

- [ ] **Deployment wizard (CLI)** — `cicdecoy tier3 deploy` walks the operator through: select profile, select scale, select provider (AWS / Azure / GCP / self-hosted), provide credentials. Generates a Terraform plan, shows the resource list and estimated monthly cost, deploys on confirmation. Monitoring agent connects back to the control plane automatically. Zero to a fully instrumented deception environment in one command.
- [ ] **Deployment wizard (dashboard)** — same workflow from the dashboard UI. Step-by-step form with live Terraform plan preview and cost estimate.
- [ ] **Provider adapters** — profiles are cloud-agnostic. Same profile deploys to AWS (VPC + EC2 + RDS), Azure (VNet + VMs + Azure SQL), GCP (VPC + Compute + Cloud SQL), or self-hosted (docker-compose + VMs via libvirt/Vagrant). Operator brings credentials, CI/CDecoy handles the rest.
- [ ] **Cost estimator** — show estimated monthly cost before deploying, based on profile, scale, and provider. "This S defense contractor profile will cost approximately $127/month on AWS us-east-1."
- [ ] **Teardown and lifecycle** — `cicdecoy tier3 destroy` removes all provisioned resources. `cicdecoy tier3 status` shows what's running, current cost, last engagement. `cicdecoy tier3 reset` snapshots state and resets after engagement.

**Persona profile contents (each includes):**

- Network topology diagram (what services, what subnets, how they connect)
- Terraform module provisioning the network, compute, and services
- Dolos content profile generating persona-appropriate data for every component
- Honeytoken placement map (what canaries, where, monitoring what exfiltration path)
- Credential graph (what credentials exist where, what they unlock, how they chain)
- Expected attacker TTP mapping (what MITRE techniques target this persona, what the pipeline should detect)
- Deception mesh configuration (how decoys reference each other, breadcrumb chains)
- Ansible playbooks for bare-metal/VM provisioning where Terraform doesn't apply
- Detection validation playbook (Caldera adversary profile to test the environment)

- [ ] **Production topology sync** — periodic sync of production infrastructure topology (service names, network layout, database schemas, Kubernetes resource types) to keep the deception environment current. When production adds a service, the deception environment gets a matching twin. Prevents drift that would reveal the deception to an attacker who has already seen the real network.
- [ ] **Community-contributed persona profiles** — persona profiles are versioned YAML/Terraform in the repository. Organizations with domain expertise (healthcare IT teams, defense contractors, financial services engineers) contribute profiles via pull request. Reviewed by maintainers for realism and completeness. This is where the open source model is uniquely powerful — no single vendor has domain expertise across all these verticals.

### HTTP Tier 2+ (Dolos-Generated Content)

HTTP Tier 2+ follows the same principle: Dolos pre-generates content at deploy time, and the Tier 2 route handlers serve it. The protocol layer (status codes, headers, redirects, auth flows) remains scripted. Only the *content* is richer.

- [ ] **Pre-generated page content** — Dolos generates realistic blog posts, user directories, file listings, and search result pages. Stored as static HTML/JSON files, served by existing Tier 2 routes.
- [ ] **Fake data seeding** — Dolos generates plausible API response datasets (user lists, config objects, database records). The Tier 2 API routes serve from these pre-generated datasets instead of hardcoded stubs.
- [ ] **Consistent internal linking** — generated pages reference each other (blog post links to author profile, API pagination works across pre-generated pages).
- [ ] **Response filtering** — extend the guardrail filter to catch infrastructure leakage in generated HTTP content.

### MySQL / PostgreSQL Decoy

- [ ] **Wire protocol implementation** — handle MySQL/PostgreSQL client handshake, authentication, and query execution.
- [ ] **SQL parser subset** — parse SELECT, INSERT, UPDATE, DELETE, SHOW, DESCRIBE. Return plausible result sets from a seeded fake schema.
- [ ] **Credential capture** — log authentication attempts with username, password, and client fingerprint.
- [ ] **Query classification** — map SQL queries to MITRE techniques (T1005 Data from Local System, T1552 Unsecured Credentials).
- [ ] **Configurable schemas** — define fake databases, tables, and seed data via profile JSON.

### Kubernetes API Decoy

- [ ] **REST API emulation** — serve a subset of the Kubernetes API (pods, secrets, configmaps, deployments, namespaces, RBAC).
- [ ] **Fake cluster state** — return plausible pod lists, secret metadata, and RBAC policies.
- [ ] **kubectl capture** — identify and log kubectl client interactions, API versions, and auth tokens.
- [ ] **Cloud metadata decoy** — emulate cloud instance metadata endpoints (169.254.169.254) for SSRF and credential harvesting detection.
- [ ] **MITRE mapping** — T1552.007 (Container API), T1613 (Container and Resource Discovery).

### SMB / File Share Decoy

- [ ] **SMB2/3 protocol handling** — share listing, directory browsing, file download.
- [ ] **Honeytoken files** — seed shares with canary documents (fake credentials, financial data, PII).
- [ ] **Access logging** — capture file enumeration patterns, download attempts, and lateral movement indicators.

### SSH Decoy: Major Fidelity Features

These are larger efforts that significantly improve deception quality for skilled attackers.

- [x] **SFTP subsystem** — asyncssh SFTPServer backed by per-session virtual filesystem. Full stat/scandir/read/write/mkdir/rmdir/remove/rename with telemetry.
- [x] **SCP protocol** — SCP binary protocol handler for upload and download. Files captured in virtual FS with telemetry. 10 MB cap.
- [x] **SSH port forwarding** — accepts local (-L), remote (-R), and dynamic (-D) forwarding requests. Logs tunnel endpoints but black-holes traffic (no actual forwarding).
- [x] **SSH agent forwarding** — accept agent forwarding requests. Log forwarded key fingerprints.
- [x] **Script execution** — `bash script.sh`, `python script.py`, `chmod +x && ./script` should attempt to parse and execute commands within the script content. Even basic line-by-line execution would be a major improvement.
- [x] **Symlink support** — `ln -s` should create symlinks in the virtual filesystem. `ls -l` should show symlink indicators. Currently silently ignored.
- [x] **Shell control flow** — `if/then/fi`, `for/do/done`, `while` loop support for one-liners. Iteration capped at 100. Supports `seq` expansion.
- [x] **Input redirection** — support `< file` (read from file) and `2>` (stderr redirect). Currently only `>` and `>>` work.
- [x] **Here-documents** — `cat << EOF ... EOF` should work. Common in attacker scripts.
- [x] **Arithmetic expansion** — `$((2+2))` should evaluate to `4`.

### CTI Pipeline — Enrichment Expansion

- [ ] **Container/Kubernetes attack patterns** — detect etcd abuse, kubelet exploitation, Docker socket abuse, CDK tool usage.
- [ ] **Additional tool signatures** — Mythic C2, PoshC2, SAMRDump, procdump, container escape tools (cdk, deepce).
- [ ] **Behavioral heuristics** — detect command chaining patterns (recon -> privesc -> exfil sequences) beyond individual technique classification.
- [ ] **Cloud service discovery** — detect `aws s3 ls`, `gcloud compute instances list`, `az vm list` and similar cloud enumeration.

### Hydra — Adaptive Deception Orchestration

Hydra is a closed-loop adaptive orchestrator that consumes CTI pipeline intelligence and dynamically adapts the deception infrastructure. See [hydra-adaptive-orchestration-spec.md](specifications/hydra-adaptive-orchestration-spec.md) for the full specification and [hydra-adr.md](design/hydra-adr.md) for engineering decision rationale.

- [ ] **HydraStrategy CRD** — new custom resource defining adaptive response policies with trigger conditions, actions, and safety constraints.
- [ ] **Decision engine** — asyncio service consuming `cicdecoy.alert.session.>`, evaluating strategies, dispatching actions.
- [ ] **Dynamic decoy deployment** — create Decoy CRs from DecoyTemplates in response to attacker classification (scanner -> advanced_threat).
- [ ] **Runtime breadcrumb injection** — NATS control messages inject files (`.ssh/known_hosts`, `.aws/credentials`, `.bash_history`) into running decoys based on attacker behavior.
- [ ] **Contextual honeytoken placement** — generate canary credentials (AWS keys, kubeconfigs, SSH keys) tailored to observed attacker interests, tracked via HoneyToken CRs.
- [ ] **Tier escalation** — automatically promote decoys from Tier 1 -> 2 -> 2+ when high-value attackers are detected (patches Decoy CR, operator reconciles). Tier 3 promotion requires pre-provisioned deception environments and routes the attacker's session into one.
- [ ] **Human approval gate** — high-risk strategies queue for operator approval before execution.
- [ ] **TTL reaper** — auto-retire dynamic decoys after configurable duration to prevent resource sprawl.
- [ ] **Safety constraints** — per-strategy cooldowns, global resource caps, circuit breaker, audit trail in TimescaleDB.
- [ ] **Default strategies** — 5 example HydraStrategy manifests: scanner-breadcrumb, operator-escalate, advanced-threat-engage, c2-detected-expand, kill-chain-alert.

### Deception Mesh — Coordinated Decoy Networks

Current honeypots are islands. Even in a fleet, each decoy operates independently. When an attacker scans from decoy A, the results are hardcoded or empty — neither is convincing. The deception mesh makes decoys aware of each other so the attacker experiences a coherent, navigable fake network.

- [ ] **Fleet-aware service discovery** — decoys query the operator for the current fleet topology. When an attacker runs nmap from SSH decoy A, scan results show HTTP decoy B and MySQL decoy C with correct ports and banners — dynamically generated from actual deployed decoys, not hardcoded.
- [ ] **Cross-decoy breadcrumb weaving** — the SSH decoy's `.ssh/config` lists the HTTP decoy's hostname. The HTTP decoy's `/config.json` has database credentials that work on the MySQL decoy. Each cross-reference is a tracked honeytoken. Dolos generates these automatically at deploy time based on fleet composition.
- [ ] **Session context propagation** — when an attacker SSH-tunnels from decoy A to decoy B, their session context carries over: source IP, credentials used, files accessed. The pipeline correlates both sessions as a single multi-hop engagement. Implemented via NATS control messages between decoy pods.
- [ ] **Dynamic topology updates** — when a new decoy joins or leaves the fleet, running decoys update their filesystem artifacts (hosts file, SSH config, nmap responses) within seconds. The network the attacker sees is always consistent with reality.
- [ ] **Multi-hop kill chain detection** — the pipeline detects when an attacker traverses multiple decoys in sequence and constructs a full lateral movement graph. Triggers higher-severity alerts than single-decoy engagement.

### Validation & Documentation

- [ ] **Deploy on VPS and collect real attacker data** — deploy CI/CDecoy on a public VPS to collect real-world attacker telemetry. This is the credibility artifact — nothing substitutes for real data from real adversaries. (#19)
- [ ] **Extract Deception as Code spec** — publish the DaC concept as a standalone specification document, independent of the CI/CDecoy implementation. Publishable, citable, and referenceable by other projects. (#17)
- [ ] **Inference gateway as Dolos backend** — the existing inference gateway becomes Dolos's LLM backend. Extract into a standalone service with prompt engine, response filter, and template cache. Runs at deploy time, not session time. (#25)

---

## v0.4.0 — Intelligence Maturity

**Goal:** Transform raw honeypot data into actionable, shareable threat intelligence with advanced analytics and visualization. Begin community engagement with real data and published reports.

**Target:** Q1 2027

### STIX / TAXII

- [ ] **STIX 2.1 full bundle export** — generate complete STIX bundles with Indicators, Observed Data, Attack Patterns, Threat Actors, and Relationships. Currently only basic indicator conversion exists.
- [ ] **TAXII 2.1 server** — serve collections of STIX objects for automated intel sharing with ISACs, partners, and other platforms.
- [ ] **Automated bundle generation** — produce STIX bundles on session close, triggered by alert thresholds, or on a schedule.

### Attacker Fingerprinting & Attribution

- [ ] **Tool fingerprint library** — expanded signature database beyond the current 48 tools. Add Mythic, PoshC2, container-specific tools.
- [ ] **Cross-session actor clustering** — identify repeat attackers across sessions using behavioral patterns, tool overlap, credential reuse, and timing.
- [ ] **Infrastructure reuse detection** — flag shared C2 infrastructure, staging servers, and proxy chains across campaigns.
- [ ] **TTP profile generation** — produce per-actor profiles summarizing observed techniques, tools, and objectives.
- [ ] **Keystroke timing analysis** — distinguish human operators from automated C2 frameworks based on inter-keystroke intervals.

### Advanced Analytics

- [ ] **Behavioral anomaly detection** — identify sessions that deviate significantly from observed baselines (unsupervised clustering).
- [ ] **Engagement effectiveness scoring** — measure which decoy configurations generate the most intelligence per session. Compare tiers, profiles, and portal types.
- [ ] **Dwell time analysis** — track how long attackers engage before abandoning or escalating. Correlate with decoy fidelity tier.
- [ ] **Campaign timeline reconstruction** — link related sessions into multi-day campaign views based on shared IOCs, timing, and behavioral similarity.
- [ ] **Campaign-level Engage reporting** — aggregate MITRE Engage activity/approach/goal mappings across sessions into campaign-level summaries. "Our DMZ deception campaign across 3 SSH and 2 HTTP decoys engaged 47 unique attackers, captured 12 novel credential sets, and mapped to 8 Engage activities." (#29)

### Attacker-Perspective Replay and Believability Scoring

Every deception tool reports what it detected. None report what the attacker experienced and whether they believed it. This is the missing feedback loop for deception operators.

- [ ] **First-person replay** — reconstruct the session from the attacker's perspective: exactly what the terminal rendered, the response latency they experienced, where the filesystem was consistent versus where it had gaps. Renders as a playable terminal recording (asciinema-compatible) with timing preserved.
- [ ] **Believability scoring** — per-session and per-decoy metric based on behavioral signals. Did the attacker escalate privileges (believed the shell was real)? Did they run honeypot fingerprinting commands and leave (detected the deception)? Did response latency spike during certain commands (timing fingerprint)? Score: 0-100 with breakdown by category (filesystem consistency, response timing, protocol compliance, behavioral engagement).
- [ ] **Deception breakpoint analysis** — identify the exact moment an attacker stops believing. Correlate with the command that triggered disengagement. "73% of attackers who fingerprinted this decoy ran `cat /proc/cpuinfo` and disconnected within 10 seconds when the output didn't match the SSH banner's claimed OS." Directly actionable for improving decoy fidelity.
- [ ] **Comparative believability** — A/B test decoy configurations by comparing believability scores across deployments. "Tier 2+ decoys with Dolos-generated home directories score 78/100 believability. Plain Tier 2 decoys score 41/100. Tier 3 deception environments score 95/100."

### MITRE Caldera Integration — Detection Validation

- [ ] **Caldera operation correlation** — ingest Caldera operation results and correlate with CTI pipeline detections. "Caldera executed T1003.008 against decoy-db-03 — did the pipeline detect it?" Identifies blind spots in the enrichment engine.
- [ ] **Detection coverage report** — for each technique in a Caldera adversary profile, report whether the CTI pipeline detected it, at what severity, and with what latency. Produces a gap analysis matrix.
- [ ] **Caldera plugin or API adapter** — lightweight integration that pushes Caldera operation metadata to a NATS subject for correlation by the CTI pipeline.

### Session-to-Adversary-Emulation Conversion

Honeypots capture firsthand recordings of what attackers do when they think nobody is watching. That data is more valuable than the alerts it generates — it can directly improve defensive testing. No deception vendor does this today.

- [ ] **Caldera adversary profile generator** — automatically convert captured sessions into Caldera adversary profiles. Each session becomes a sequence of abilities with realistic timing. Command sequences, tool usage, and decision points are preserved. Output: a deployable Caldera YAML that replays the attacker's exact behavior against production defenses.
- [ ] **Atomic Red Team test generator** — convert individual techniques observed in sessions into Atomic Red Team test definitions. Each observed command maps to an atomic test with the exact syntax the attacker used, not a generic example.
- [ ] **Sigma rule generator** — from observed attacker behavior, generate Sigma detection rules that would catch the same activity on production hosts. "This attacker ran `curl http://169.254.169.254/latest/meta-data/` — here's a Sigma rule for IMDS access attempts."
- [ ] **Adversary emulation library** — curated collection of generated profiles from real deployments (anonymized). Published as a versioned dataset. The equivalent of Atomic Red Team tests, but derived from real attacker behavior rather than threat reports.

### Dashboard Enhancements — Visualization

- [ ] **Attack graph visualization** — D3.js/Vis.js node-link diagram showing attacker movement across decoys, techniques used at each hop, and temporal progression.
- [ ] **Geographic attack map** — world map with attack origin heatmap overlay. Currently geo data is returned by API but not visualized on a map.
- [ ] **Session replay annotations** — overlay MITRE technique markers, tool signature badges, and kill chain phase transitions on the terminal replay timeline.
- [ ] **Trend analysis** — 7/14/30-day views for technique frequency, tool prevalence, attacker IP churn, and engagement metrics.
- [ ] **Technique co-occurrence matrix** — which techniques co-occur in the same session. Reveals attacker playbooks.
- [ ] **MITRE ATT&CK coverage matrix** — visualize which techniques the current decoy fleet can detect vs. total ATT&CK surface.
- [ ] **Comparative analytics** — "which decoys are most engaging?" view comparing session duration, command count, and intelligence yield across configurations.

### Dashboard Enhancements — Export & Reporting

- [ ] **CSV export** — download session lists, events, IOCs, and technique frequencies as CSV.
- [ ] **JSON export** — full session data export for external analysis tools.
- [ ] **PDF intelligence reports** — generate formatted briefing documents with executive summary, technique breakdown, IOC table, and session highlights.
- [ ] **Session replay export** — download terminal sessions as .cast (asciinema format) for sharing and archival.
- [ ] **Scheduled reports** — automated daily/weekly/monthly intelligence summaries delivered via email or webhook.

### CLI Completions

- [ ] **Implement CLI DB client methods** — ExportIntel, GenerateReport, analytics queries. Currently ~70% stubbed.
- [ ] **intel export command** — complete the `cicdecoy intel export --format stix|csv|json` implementation.
- [ ] **intel report command** — complete the `cicdecoy intel report --format md|html|pdf` implementation.
- [ ] **intel mitre heatmap format** — complete the `--format heatmap` terminal visualization.

### Attack Playbook Library

The inverse of D2KB. Instead of "how do I deploy deception," this answers "what are attackers actually doing once they land on a honeypot?" Curated from real CI/CDecoy telemetry.

- [ ] **Playbook catalog** — documented attack sequences observed in real deployments: common command chains, tool progressions, timing patterns, and decision points where attackers choose to escalate or abandon. Published as a versioned dataset in the repository.
- [ ] **Behavioral baselines** — statistical profiles of attacker behavior by category: automated scanners (fast, shallow, predictable), manual operators (slow, deep, adaptive), red team tools (signature-heavy, technique-diverse). Used by the anomaly detection engine and useful as standalone reference material.
- [ ] **TTP frequency analysis** — which MITRE techniques appear most often in honeypot sessions, which co-occur, and which sequences predict escalation. Published as periodic reports from real deployment data.
- [ ] **Credential reuse patterns** — how often exfiltrated credentials are used, time-to-use distributions, and which credential types (SSH keys vs passwords vs API tokens) are most targeted.

### Deception Telemetry Standard

Every honeypot has its own log format. CI/CDecoy can define the standard.

- [ ] **Open event schema specification** — formalize the internal event schema (currently implicit in pipeline.py) as a published JSON Schema and Protocol Buffer definition. Versioned, documented, with field semantics and example payloads for each event type.
- [ ] **STIX extension for deception** — propose a STIX 2.1 extension for deception-specific observed data: decoy identity, fidelity tier, attacker belief state, honeytoken interaction chains. Submit to OASIS for consideration.
- [ ] **Community adoption tooling** — provide schema validation libraries (Python, Go, JS) and example producers so other honeypot projects can emit CI/CDecoy-compatible events without adopting the full platform.

### Collaborative Deception Intelligence

Every honeypot operator sees their own data in isolation. The deception community has no shared understanding of what works, what gets fingerprinted, and what attackers actually do. Open source makes data sharing possible in a way commercial vendors cannot.

- [ ] **Opt-in telemetry channel** — anonymized, aggregated telemetry from CI/CDecoy deployments. Operators choose what to share: decoy configurations, engagement durations, technique frequencies, fingerprinting detection rates. No raw session data, no IPs, no credentials. Data flows to a public aggregation endpoint or federated peer-to-peer sync.
- [ ] **Deception effectiveness benchmarks** — from aggregated telemetry, publish statistical findings: "Decoys with realistic bash_history engage attackers 3x longer than empty home directories." "Tier 2 SSH decoys detect 40% more techniques than Tier 1." "OpenCanary gets fingerprinted within 30 seconds by 60% of attackers; Cowrie with custom responses lasts 4 minutes." These are the metrics the deception community lacks.
- [ ] **Behavioral prediction models** — from aggregated session data, build models that predict attacker next-actions. "Attackers who run whoami followed by cat /etc/passwd within 5 seconds have a 70% probability of attempting credential dump within 2 minutes." This is intelligence that only deception platforms produce — traditional detection never sees pre-compromise behavior because attackers don't behave naturally when they know they're being watched.
- [ ] **Community defense feed** — publish a structured feed of observed attacker behavioral patterns (not IOCs, which are low-value and ephemeral). Consumable as a STIX feed, a JSON API, or a CI/CDecoy-native subscription. The more deployments contribute, the better the feed gets. Network effects.

### Community & Adoption

- [ ] **Community outreach** — share the Deception as Code concept and working demo. Twitter/X thread, MITRE Engage Slack, DEF CON/BSides submission, blog series. (#20)
- [ ] **Engage MITRE network** — with real VPS telemetry, a published threat intelligence report, and a working CALDERA plugin, reach out to MITRE contacts. Time for ATT&CKcon planning cycles. (#31)
- [ ] **CALDERA plugin prototype** — CALDERA ability to deploy CI/CDecoy decoys, detect attacker techniques, and produce gap analysis reports. Key credibility play for MITRE engagement. (#26)
- [ ] **First published threat intelligence report** — produce a report from real VPS attacker data showing campaign tracking, ATT&CK mapping, and intelligence findings.

### Deception Deployment Knowledge Base (D2KB)

Most organizations want to deploy deception but don't know how. The security industry has decades of investment in detection and response tooling, but deception remains a craft skill held by a small number of practitioners. There are no widely adopted frameworks for deciding what to deploy, where to place it, or how to measure whether it's working. Open source honeypots exist but documentation is scattered across abandoned wikis, conference talks, and GitHub issues. The result: teams that would benefit from deception don't adopt it because the barrier to entry is expertise, not technology.

D2KB addresses this by codifying deception deployment knowledge into a structured, queryable knowledge base with an optional conversational interface.

- [ ] **Honeypot catalog** — structured dataset covering open source honeypots (Cowrie, Dionaea, OpenCanary, HoneyDB, T-Pot, Glutton, Conpot, Heralding, Mailoney, etc.) with: protocols supported, fidelity level, resource requirements, deployment methods (Docker/K8s/systemd/cloud function), maintenance burden, known fingerprinting weaknesses, MITRE ATT&CK technique coverage, and CI/CDecoy adapter availability where applicable.
- [ ] **Placement rule engine** — maps network segment types (DMZ, internal server VLAN, cloud VPC, OT/ICS network, developer workstation subnet) to recommended honeypot types with rationale. Accounts for existing infrastructure, threat model, and resource constraints. "You have a flat network with 3 database servers and no east-west segmentation -- place a MySQL honeypot on the same subnet as production databases to detect lateral movement."
- [ ] **Threat model mappings** — link common adversary profiles (ransomware operators, APT groups, insider threats, red teams) to specific decoy configurations that target their expected TTPs. "Ransomware operators typically scan for open RDP, SMB, and SSH. Deploy decoys on these protocols with credential capture enabled."
- [ ] **Deployment guide library** — step-by-step deployment guides for each cataloged honeypot across common environments. Not just "docker run" -- covers network placement, firewall rules, log forwarding, monitoring, and what to do when the honeypot captures activity.
- [ ] **Conversational advisor (optional)** — RAG-based chat interface over the knowledge base, powered by the existing inference gateway (Ollama). Self-hosted, air-gap friendly. Answers questions like "What should I deploy to detect lateral movement in my AWS VPC?" with specific, actionable recommendations including deployment configs. Ships as a separate Helm chart with its own vector store.
- [ ] **Continuous assessment mode** — connects to the running CI/CDecoy deployment, reads the current decoy inventory and network topology, and surfaces coverage gaps: "You have SSH decoys on 3 subnets but no HTTP decoys. Web-based recon on your internal network would bypass all deception." Runs on a schedule or on-demand.
- [ ] **Manifest generation** — the advisor can produce ready-to-apply Decoy CRD YAML or docker-compose snippets directly from a conversation. "Deploy a Tier 2 SSH honeypot mimicking an Ubuntu bastion host on the DMZ subnet" produces a complete, deployable manifest.
- [ ] **Community-contributed knowledge** — the catalog and placement rules are stored as versioned YAML/JSON files in the repository. External contributors can add honeypot entries, deployment guides, and placement rules via pull requests without touching application code.

---

## v0.5.0 — Enterprise Operations

**Goal:** Production-harden the platform for enterprise environments with fleet management, multi-cloud deployment, and operational tooling.

**Target:** Q2-Q3 2027

### Fleet & Lifecycle Management

- [ ] **Auto-credential rotation** — scheduled rotation of decoy identities (hostnames, credentials, SSH keys, banners) to prevent attacker targeting. Configurable via CRD annotations. CLI `rotate` command currently stubbed.
- [ ] **Implement CLI K8s client stubs** — RotateDecoy, RotateAllDecoys, ScaleFleet, FleetDetail, ListFleets, ListProfiles, GetProfile, RunFidelityTests, WaitForDecoys. Currently ~50% stubbed.
- [ ] **Fleet scaling** — `cicdecoy fleet scale <name> --replicas 20` with intelligent distribution across nodes/zones.
- [ ] **Health monitoring & auto-recovery** — detect degraded decoys (crash loops, resource exhaustion) and automatically restart or replace them.
- [ ] **Canary deployment** — deploy new decoy configurations to a subset of the fleet before rolling out globally.
- [ ] **Pod Disruption Budgets** — ensure minimum decoy availability during cluster maintenance.
- [ ] **HPA for inference/dashboard** — autoscaling based on request volume or event throughput.

### Operator Improvements

- [ ] **Validating webhook** — reject invalid Decoy specs at admission time (e.g., Tier 2+ without Dolos-generated content, invalid port ranges).
- [ ] **Mutating webhook** — inject defaults (resource limits, security context, labels) into Decoy specs.
- [ ] **Kubernetes events** — emit events on reconciliation success/failure for audit trail and debugging.
- [ ] **NetworkPolicy creation** — CRD supports `spec.network.allowEgressCIDRs` but operator doesn't create matching NetworkPolicies. Implement this.
- [ ] **Session migration** — when decoy spec changes, gracefully drain active sessions before rolling out new pods.
- [ ] **DecoyFleet reconciliation** — operator should reconcile DecoyFleet CRDs into N Decoy instances with distribution rules.
- [ ] **DecoyTemplate reconciliation** — operator should reconcile DecoyTemplate CRDs, allowing parameterized decoy creation.
- [ ] **DecoyProfile CRD** — define and reconcile DecoyProfile as a first-class CRD (currently referenced but not defined).
- [ ] **Status conditions** — richer status reporting with conditions for each sub-resource (deployment ready, service created, credentials provisioned).
- [ ] **HoneyToken CRD reconciliation** — operator support for the HoneyToken CRD (currently a reserved stub).

### Decoy Management Dashboard

- [ ] **Deploy decoys from dashboard** — full decoy lifecycle management without CLI or kubectl. The dashboard becomes the primary control plane for non-GitOps workflows:
  - Deployment wizard — guided form: select decoy type (SSH/HTTP/MySQL/K8s API) -> configure identity (hostname, OS, banner) -> set authentication (credentials, mode) -> place honeytokens (pick from templates or custom) -> select namespace -> deploy. Live validation against CRD schema.
  - Fleet table with actions — start, stop, restart, scale, rotate credentials, destroy. Bulk operations on selected decoys.
  - Real-time deployment status — watch pod rollout progress, see readiness probes pass, live log streaming from new decoys.
  - Honeytoken management — place, rotate, and monitor honeytokens across decoys from a unified view. Drag-and-drop token placement onto a decoy fleet map.
  - One-click templates — pre-built decoy configurations ("DMZ SSH honeypot", "Internal web app", "Cloud credential trap") that deploy with a single click.
  - YAML escape hatch — switch to raw YAML editor for advanced configuration. Schema validation and diff preview before apply.
- [ ] **Fleet overview** — visual map of deployed decoys with status, last activity, and intelligence yield.
- [ ] **Configuration editor** — browser-based YAML editor with schema validation and autocompletion for decoy manifests.
- [ ] **Profile builder** — interactive UI to assemble OS personality profiles (hostname, packages, users, filesystem).
- [ ] **Alert management** — search/filter past alerts, acknowledge, annotate, mark as false positive.
- [ ] **Custom alerting rules** — define thresholds in the UI (e.g., "alert if >10 commands in <60s from same IP").

### Multi-Cloud & Infrastructure

- [ ] **Terraform modules** — deploy CI/CDecoy to AWS EKS, GCP GKE, and Azure AKS with a single `terraform apply`. Include VPC, IAM, and storage configuration.
- [ ] **Ansible playbooks** — bare-metal and VM deployment for non-Kubernetes environments.
- [ ] **Cloud VPC integration** — automated VPC peering and route injection to place decoys on production subnets without manual network configuration.
- [ ] **Cloud firewall coordination** — automated IP blocking via AWS Security Groups, Azure NSGs, or GCP firewall rules on critical alerts.
- [ ] **Air-gapped deployment automation** — extend the v0.2.0 Zarf package with private registry mirroring, offline Helm repo, and automated pre-flight validation. The Zarf package provides the bundle; this adds operational tooling around it.

### Deception-Informed Defense Hardening

Honeypots tell you exactly what attackers try first, what they look for, and what they escalate to. Use that data to automatically generate actionable hardening guidance for real infrastructure — not generic best practices, but specific, evidence-based recommendations derived from observed attacker behavior against your decoys.

- [ ] **Hardening recommendation engine** — analyze accumulated session data and generate specific, prioritized recommendations: "Attackers attempted to read /etc/shadow within the first 60 seconds in 83% of sessions. Ensure production Linux hosts have file integrity monitoring on /etc/shadow with sub-60-second alerting. Here is the auditd rule, the OSSEC config, and the Falco rule."
- [ ] **Detection rule generation** — from observed attacker commands, automatically generate detection rules for production deployment: Sigma rules for SIEM, Falco rules for Kubernetes, auditd rules for Linux, Sysmon configs for Windows. Each rule includes the real attacker command that inspired it and the CI/CDecoy session ID for provenance.
- [ ] **Attack surface prioritization** — rank which assets/services/credentials attackers target most aggressively. "SSH keys at /home/deploy/.ssh/id_rsa were accessed in 4 of 7 sessions that progressed beyond initial recon. Rotate this credential type on a 7-day cycle on production hosts." Prioritization is evidence-based, not assumption-based.
- [ ] **Hardening validation loop** — after a recommendation is implemented on production, the platform verifies the detection actually fires by running the corresponding adversary emulation test (from the session-to-emulation pipeline). Closes the loop: deception captures behavior, generates a fix, and verifies the fix works.

### Testing Maturity

- [ ] **Mutation testing (Python)** — integrate [mutmut](https://github.com/boxed/mutmut) or [cosmic-ray](https://github.com/sixty-north/cosmic-ray) into CI for the Python services (SSH decoy, HTTP decoy, CTI pipeline, inference). Mutation testing measures whether tests actually catch bugs, not just whether they execute code — a test suite with 90% line coverage but weak assertions passes mutants silently. Target: <30% mutant survival rate on critical modules (command_router, pipeline enrichment, response_filter, honeytoken registry). Run as a nightly or weekly CI job (too slow for per-PR).
- [ ] **Mutation testing (Go)** — integrate [gremlins](https://github.com/go-gremlins/gremlins) or [ooze](https://github.com/gtramontina/ooze) for the Go services (CLI, SIEM forwarder, operator, adapters). Same philosophy: verify that the existing Go test suite catches real faults, not just exercises code paths.
- [ ] **Mutation testing (Frontend)** — integrate [Stryker](https://stryker-mutator.io/) for the React dashboard. Focus on components with business logic (session triage, kill chain timeline, honeytoken drill-down) rather than pure display components.
- [ ] **Load testing** — k6 or Locust scripts simulating concurrent attacker sessions against the full stack (SSH connections, event pipeline throughput, dashboard API under load). Establish baseline performance numbers and regression thresholds.
- [ ] **Chaos testing** — fault injection (network partitions, NATS outages, TimescaleDB restarts, inference timeout) to verify graceful degradation. The decoy should never crash or reveal itself as fake under infrastructure failure.

### Operational Tooling

- [x] **Backup & restore** — automated TimescaleDB backups via Helm CronJob with pg_dump, gzip compression, retention-based pruning, and configurable PVC storage.
- [ ] **Database migrations** — schema migration framework for upgrades (currently manual SQL).
- [ ] **Log retention policies** — configurable archival to S3/GCS/Azure Blob with lifecycle rules. NATS streams currently hardcoded to 72h.
- [ ] **Grafana dashboard templates** — pre-built dashboards for decoy health, event rates, alert volumes, pipeline latency, and SIEM forwarder throughput. Prometheus metrics are scraped but no dashboards exist.
- [ ] **Cost estimation** — resource calculator for planning fleet deployments (CPU, memory, storage, inference GPU per decoy count and tier).
- [ ] **Distributed tracing** — OpenTelemetry integration for request correlation across services (decoy -> NATS -> pipeline -> dashboard).

### Multi-Tenancy & Access Control

- [x] **Dashboard API-key authentication** — all API endpoints gated with `X-API-Key` header or `?api_key=` query param. Auto-generated keys on first deploy.
- [ ] **Multi-user RBAC** — replace single shared API key with per-user authentication, role-based views (admin, analyst, read-only).
- [ ] **OIDC/SAML integration** — SSO via Okta, Azure AD, or other identity providers.
- [ ] **Audit logging** — who accessed what data, when. Required for compliance.
- [ ] **API key rotation** — scheduled key rotation with grace period for active sessions.
- [ ] **Namespace isolation** — separate decoy fleets, dashboards, and RBAC per team/tenant.

### CLI Enhancements

- [ ] **TUI mode** — interactive terminal UI (bubbletea/lipgloss) with:
  - Fleet overview panel — live decoy status, health indicators, interaction counts, sortable/filterable table.
  - Session watcher — real-time streaming of active sessions with command preview. Select a session to drill into full terminal replay.
  - Decoy deployment wizard — step-through flow for creating Decoy CRs: select type -> configure identity -> set credentials -> choose honeytokens -> deploy. YAML preview before apply.
  - Honeytoken dashboard — trigger feed, placement map, credential correlation alerts.
  - Event firehose — scrolling live feed of all NATS events with severity coloring and ATT&CK technique badges.
  - Keyboard-driven — vim-style navigation, `/` search, `q` quit, `?` help, tab switching between panels.
- [ ] **Shell completion** — Bash, Zsh, Fish, and PowerShell autocompletion generation (Cobra built-in, just needs wiring).
- [ ] **Profile management** — `cicdecoy profile create/edit/list/show` for managing OS personality profiles.
- [ ] **Fidelity testing** — `cicdecoy validate --fidelity` to probe deployed decoys and score their realism. Currently prints "not yet implemented."
- [ ] **Caldera-driven fidelity testing** — run Caldera adversary profiles against deployed decoys to automatically score realism. For each ability executed, measure whether the decoy responded convincingly or revealed itself as a honeypot. Feed results into a per-decoy fidelity score.
- [ ] **Progress bars** — visual progress indicators for long-running operations (deploy, rotate, export).
- [ ] **Proper K8s client** — replace subprocess kubectl wrapper with native Kubernetes Go client library for reliability and performance.

---

## v1.0.0 — Production GA

**Goal:** Stable, documented, and battle-tested release suitable for production security operations.

**Target:** Q4 2027 - Q1 2028

### Stability & Compatibility

- [ ] **CRD versioning** — migrate from v1alpha1 to v1 with conversion webhooks for backwards compatibility.
- [ ] **Helm upgrade path** — tested upgrade from every minor version with pre-upgrade backup hooks and CRD migration.
- [ ] **API stability guarantee** — versioned REST API with deprecation policy for dashboard endpoints.
- [ ] **Performance benchmarks** — documented throughput (events/sec), latency (enrichment pipeline p50/p99), and resource consumption per decoy type and tier.
- [ ] **Materialized views** — pre-aggregated stats for faster dashboard loads on large datasets.
- [ ] **Query cursor pagination** — replace offset-based pagination with cursor-based for consistent performance at scale.

### Decoy-as-a-Sensor

Most teams already run honeypots. They won't rip them out to adopt CI/CDecoy. Meet them where they are.

- [ ] **Universal honeypot agent** — lightweight single binary (~10MB) that sits next to any existing honeypot (Cowrie, Dionaea, OpenCanary, T-Pot, Conpot), tails its logs, normalizes them into the CI/CDecoy event schema, and publishes to NATS. Instant CTI pipeline, MITRE mapping, kill chain detection, and SIEM forwarding for honeypots that currently just dump JSON to disk. Supports file tailing, syslog ingestion, and direct log parsing. Configurable per-honeypot parsers shipped as YAML rulesets.
- [ ] **Cloud function decoys** — lightweight decoy agents that run as AWS Lambda functions, GCP Cloud Run services, or Azure Functions for environments where Kubernetes isn't available. Each function listens on a specific protocol, captures interactions, and publishes events to the NATS bus over a secure WebSocket tunnel. Expands the deployable surface beyond Kubernetes.
- [ ] **systemd service decoys** — single-binary decoy agents for bare-metal and VM environments. Install via apt/yum package or curl one-liner. Runs as a systemd service, connects to the NATS bus, participates in the full pipeline. No container runtime required.

### CI/CD Pipeline Deception

Supply chain compromise is where the industry is heading. Deception should cover build pipelines, not just production networks.

- [ ] **CI/CD canary credentials** — plant honeytoken credentials in CI/CD systems (GitHub Actions secrets, GitLab CI variables, Jenkins credentials store, AWS SSM Parameter Store). If an attacker compromises a build pipeline and uses the credentials, CI/CDecoy detects it. Implemented as a GitHub App, GitLab webhook integration, and Jenkins plugin that plants and monitors tokens.
- [ ] **Source code honeytokens** — plant fake credentials in source repositories (`.env.example` with real-looking but monitored AWS keys, database connection strings, API tokens). Triggers when the credentials are used anywhere. Detects both repository compromise and credential scanning by automated tools.
- [ ] **Container image honeytokens** — embed monitored credentials in container images pushed to registries. Detects when images are pulled and credentials extracted by attackers who gain registry access.

### Integration Ecosystem

- [ ] **Incident response automation** — when a kill chain is detected, automatically create an incident in the SOC's ticketing system (Jira, ServiceNow, PagerDuty incident). Includes the full session timeline, MITRE mapping, honeytoken correlation, and recommended response actions. Configurable per alert severity and type.
- [ ] **SOAR connectors** — Splunk SOAR, Palo Alto XSOAR, and Tines playbook templates for automated investigation and response.
- [ ] **NDR integration** — bidirectional integration with Zeek and Suricata for network-level correlation.
- [ ] **Identity provider integration** — Okta/Azure AD for honeytoken credential generation that mimics real org credential patterns.
- [ ] **Automated response** — on critical alerts: block attacker IP via cloud firewalls, create JIRA/ServiceNow ticket, isolate host via EDR API.
- [ ] **Adapter completions** — production-ready Cowrie, Dionaea, and T-Pot adapters with full test coverage and checkpoint management.
- [ ] **T-Pot adapter HTTP layer** — complete the Elasticsearch polling implementation (currently ~10%).
- [ ] **Adapter checkpointing** — resume-from-position on restart so adapters don't reprocess or lose events.

### SSH Decoy — Advanced Fidelity

- [ ] **Interactive editor simulation** — `vi`/`vim`/`nano` should present a basic editor interface (even if non-functional). Currently returns empty string.
- [ ] **Python/Node REPL** — `python3` and `node` should show an interactive prompt. Log entered expressions.
- [ ] **Docker/kubectl stubs** — `docker ps`, `docker images`, `kubectl get pods` should return profile-driven realistic output instead of generic stubs.
- [ ] **Package manager simulation** — `apt install <pkg>` should simulate downloading and installing. `pip install` should show progress.
- [ ] **Process accounting** — `ps aux` CPU/memory percentages should vary realistically over time, not always show 0.0%.
- [ ] **Network interface realism** — MAC addresses, TX/RX byte counters should be plausible and session-consistent.
- [ ] **Multiple concurrent channels** — support parallel SSH channels (interactive shell + SFTP + port forward) in one connection.
- [ ] **Tab completion for created files** — files created during session should appear in tab completion. Currently hardcoded at boot.

### Deception Quality Assurance

- [ ] **Honeypot fingerprint resistance scanner** — automated tool that probes deployed decoys using known honeypot detection techniques (Shodan honeypot tags, SSH banner analysis, timing fingerprinting, protocol compliance checks, missing expected services). Reports which decoys would be identified as fake by an attacker using publicly available tools. Produces a per-decoy realism score.
- [ ] **Purple team playbook runner** — built-in adversary simulation that runs 10-15 canned attack playbooks (recon, credential theft, lateral movement, exfiltration) against your own decoys. Verifies detection coverage without requiring external tools like Caldera. Output: "Playbook 'ransomware-recon' executed 8 techniques, your fleet detected 6 (75%)."
- [ ] **Decoy network topology visualization** — visual map showing how decoys relate to each other and to real infrastructure. The SSH bastion decoy's `.ssh/config` lists the HTTP decoy's hostname. The HTTP decoy's config has credentials for the MySQL decoy. Shows breadcrumb trails and coverage gaps — subnets without deception are blank areas on the map.
- [ ] **Continuous realism monitoring** — scheduled probes that verify decoys still respond realistically after updates, config changes, or infrastructure drift. Alert when a decoy's realism score drops below a threshold.

### Compliance & Reporting

- [ ] **Regulatory compliance mappings** — pre-built mappings for NIST 800-53 (SC-26 Honeypots, SC-30 Concealment and Misdirection, SC-35 Honeyclients), MITRE D3FEND, and ISO 27001 Annex A. When an auditor asks "show me your deception controls," export a report that maps CI/CDecoy's capabilities to control requirements with evidence (deployment configs, event logs, detection metrics).
- [ ] **Scheduled intelligence reports** — automated weekly/monthly PDF generation: decoy uptime, events captured, honeytokens triggered, MITRE coverage, mean time to detect, top attacker IPs, campaign summaries. Delivered via email or webhook.
- [ ] **Session replay export** — download terminal sessions as self-contained HTML files that play back in any browser without a server. Useful for incident reports, threat briefings, and training. The replay data already exists; this packages it as a shareable artifact.
- [ ] **Audit trail** — immutable log of all administrative actions (decoy deployments, config changes, triage updates, data exports) for compliance and forensic purposes.

### Research & Training

- [ ] **CTF mode** — pre-built challenge scenarios with scoring, time limits, and leaderboards.
- [ ] **Red team training scenarios** — guided exercises for security teams to practice detection and response using CI/CDecoy.
- [ ] **Caldera + CI/CDecoy purple team lab** — turnkey purple team environment where Caldera runs adversary emulation campaigns against a CI/CDecoy decoy fleet, and analysts train on detecting and responding to the activity through the dashboard. Pre-built adversary profiles tuned for deception environments. Includes scoring: how many techniques did the analyst identify via the dashboard vs. how many Caldera actually executed?
- [ ] **Academic dataset export** — anonymized session data export in standard formats for security research.
- [ ] **A/B testing framework** — deploy two decoy configurations and compare engagement metrics, intelligence yield, and attacker behavior.
- [ ] **Fidelity scoring system** — automated scoring of how convincing a decoy is, based on response accuracy, timing realism, and protocol completeness.

### Additional Protocol Decoys

- [ ] **RDP** — Remote Desktop Protocol emulation for Windows-focused environments.
- [ ] **FTP/SFTP** — file listing, upload capture, credential harvesting.
- [ ] **DNS** — zone transfer responses, DNS tunnel detection, query logging.
- [ ] **SMTP** — mail relay emulation for spam/phishing campaign detection.
- [ ] **Redis / Memcached** — in-memory datastore emulation for cloud environments.
- [ ] **Telnet** — legacy protocol emulation for OT/IoT environments.

### Dashboard — Polish

- [ ] **Light mode / theme toggle** — currently dark-only. Some SOC environments prefer light mode.
- [ ] **Accessibility audit** — WCAG AA compliance (focus indicators, ARIA labels, color contrast, screen reader support).
- [ ] **Mobile optimization** — responsive design exists but isn't optimized for tablet/phone use.
- [ ] **Custom query builder** — SQL/DSL interface for ad-hoc data exploration.
- [ ] **Bulk actions** — export multiple sessions, annotate/tag sessions, mark as false positive.
- [ ] **Campaign tracking** — group related sessions by shared IOCs, timing, or behavioral similarity.
- [ ] **Response compression** — gzip API responses for bandwidth-constrained environments.

---

## Beyond v1.0

The long-term vision: CI/CDecoy becomes the platform where deception captures attacker behavior, that behavior feeds offensive testing, testing validates detection, detection informs hardening, and hardening guides deception placement. A closed loop where every component makes the others better.

### Platform Evolution

- **Managed CI/CDecoy (SaaS)** — hosted deployment option for teams that don't want to run Kubernetes.
- **Decoy marketplace** — community-contributed profiles, response databases, and protocol plugins with vetting and quality scoring.
- **Multi-cluster federation** — cross-cluster decoy placement with centralized dashboard and intelligence aggregation.
- **Deception orchestration API** — a stable, documented API that other security tools can call to deploy decoys, query intelligence, and receive alerts. CI/CDecoy as infrastructure, not just a product.

### Intelligence

- **ML-driven adaptive placement** — automatically recommend decoy placement based on network topology, traffic patterns, and threat intelligence.
- **YARA integration** — scan uploaded files and command payloads against YARA rules for malware classification.
- **Behavioral graph database** — Neo4j/Dgraph for relationship-rich queries across sessions, actors, techniques, and infrastructure.
- **Predictive engagement modeling** — from collaborative intelligence data, predict which decoy configurations will be most effective against specific attacker profiles before deployment.

### Emerging Threats

- **Supply chain deception** — fake package registries (npm, PyPI), container registries, and artifact repositories as honeypots. Detects dependency confusion attacks and registry compromise.
- **AI-powered reconnaissance detection** — detect when attackers use LLMs or automated tools to probe decoy filesystems for inconsistencies or honeypot indicators. The arms race between AI-generated deception and AI-powered fingerprinting.
- **IoT/OT protocol decoys** — Modbus, BACnet, DNP3, MQTT for industrial control system environments.
- **Cloud API honeypots** — fake cloud provider metadata endpoints, IAM role assumption traps, and storage bucket decoys for cloud-native attack detection.

### Operational

- **Active defense integration** — coordinate with endpoint agents to deploy decoys dynamically in response to detected threats.
- **Deception effectiveness metrics** — quantify the security value of deception deployments (MTTD improvement, false positive reduction, technique coverage delta).
- **Cost/benefit analysis** — automated ROI calculation based on intelligence generated vs. infrastructure cost.
- **Deception maturity model** — a framework for organizations to assess and improve their deception program over time, from ad-hoc honeypot deployment to fully integrated, intelligence-driven deception operations.

---

## Current Implementation Status

For transparency, here is the completion status of each major component as of v0.2.0-dev:

| Component | Completion | Key Strengths | Key Gaps |
|-----------|-----------|---------------|----------|
| **SSH Decoy** | 92% | 60+ commands, pipes, awk, COW filesystem, SCP/SFTP, port forwarding, for/while/if, globs, honeytokens, 3 tiers | No symlinks, no script execution, no here-documents |
| **HTTP Decoy** | 80% | 10 login portals, attack detection, tool fingerprinting, honeytoken file serving | No Dolos-generated content (Tier 2+), no WebSocket, no OAuth flows |
| **CTI Pipeline** | 92% | 70+ MITRE techniques, 48 tools, kill chain detection, Engage, honeytoken enrichment, credential correlation | No threat feeds, no YARA |
| **Session Analyzer** | 95% | Behavioral scoring, classification, dangerous progressions | No ML/anomaly detection |
| **Dashboard Backend** | 85% | 13 API endpoints, SSE, session replay, geo data, API-key auth | No export, no custom queries, no decoy management |
| **Dashboard Frontend** | 85% | 5 pages (Overview, Sessions, Intelligence, Honeytokens, Fleet), 11 components, real-time SSE, terminal replay, geo table, duration histogram | No attack graph, no geo map overlay, no export |
| **Operator** | 75% | Reconciles Decoy -> Deployment+Service+Secret, honeytoken manifest | No webhooks, no events, no NetworkPolicy, no Fleet/Template |
| **CLI** | 65% | deploy, destroy, sessions, intel, validate, logs | rotate/fleet/profile stubbed, K8s client ~40% implemented |
| **SIEM Forwarder** | 80% | JSON, CEF, syslog, Splunk HEC, Elasticsearch, webhook | LEEF/ECS incomplete, no dead-letter, no circuit breaker |
| **Adapters** | 40% | Cowrie draft, Dionaea draft, T-Pot stub, common schema | No checkpoint, no backfill, T-Pot ~10% complete |
| **Helm Chart** | 80% | Full deployment, CRDs, auto-generated secrets, GHCR defaults | No webhooks, no HPA, Network Policy disabled |
| **Infrastructure** | 98% | docker-compose zero-config, 5 CI workflows, E2E k3d, CodeQL, Trivy, golangci-lint, Prettier, Chainguard images, SBOM, cosign, OpenSSF Scorecard | No Terraform/Ansible, no Zarf package |
| **Honeytoken System** | 85% | Shared registry, SSH+HTTP detection, env var monitoring, operator integration, CTI enrichment, credential correlation, dashboard page with drill-down, 82+ tests | No Type 2 (external monitoring), no Dolos integration, no CLI commands |
| **Testing** | 90% | ~1,200 tests (885 Python, 131 Go, 253 Frontend, 82 honeytoken, 15 contract, 30 fuzz), 60% coverage threshold | No mutation testing, no load testing, no chaos testing |

---

## Contributing to the Roadmap

We welcome community input on roadmap priorities. If you have a use case that isn't covered, or you'd like to contribute to a planned feature:

1. **Discuss first** — open a [GitHub Discussion](https://github.com/csquare-d/CICDecoy/discussions) describing your use case and proposed approach.
2. **Check the issues** — each roadmap item will have a corresponding GitHub issue tagged with `roadmap` for tracking.
3. **Start small** — even partial implementations, prototypes, and design docs are valuable contributions.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for development setup and contribution guidelines.
