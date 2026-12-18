# v0.2.0 — Operational Readiness

## What this does

Makes CICDecoy usable by SOC teams. Alerts go where operators look, honeypots produce real threat intelligence, and SIEM integration works out of the box.

## Changes

**Alerting** — Email (SMTP), generic webhook, routing rules (severity/decoy/event-type with globs), HMAC-SHA256 webhook signing.

**Threat Intel** — GreyNoise, abuse.ch, AlienVault OTX, Shodan. In-memory + DB cache. Cross-session IOC correlation detects the same IP/credential/tool across sessions and decoys.

**SIEM** — Sentinel, Datadog, Elastic Data Streams (ILM auto-setup), Splunk HEC batching. LEEF and ECS formatters completed. Event filtering by severity/type/decoy. Circuit breaker. Webhook signing.

**CLI** — `cicdecoy honeytoken list|get|triggers|delete`.

**SSH Decoy** — 301 commands (was 193). MITRE coverage 90.6% (was 77%). /proc filesystem. 11 env vars. Sudo realism. Brace expansion.

**HTTP Decoy** — Security headers, X-Powered-By spoofing, CORS, attack classification wired into CTI pipeline.

**Dashboard** — JetStream durable subscription. Alert stream subscription. Session triage (new/in-progress/reviewed/escalated). Kill chain timeline API. Sensor health endpoints.

**Infrastructure** — Zarf air-gapped package. govulncheck in CI. Multi-node deployment guide.

**Bug fixes** — 165 total. Notable: DB events ACKed before persistence, SSH channel count leak, honeytoken alert suppression, dashboard brute-force bypass, SFTP quota bypass, session analyzer race condition, double session.end emission, tactic casing breaking kill chain detection.

## Numbers

- 154 files changed, +21,077 / -3,906
- 1,591 Python tests passing
- 16 Go packages passing
- ~225 new test cases across 10 new test files

## Test plan

- [ ] CI passes (all workflows)
- [ ] `docker-compose up` — stack starts, services healthy
- [ ] SSH into decoy, run commands, verify events in dashboard
- [ ] Trigger honeytoken, verify critical alert
- [ ] Check `/api/health/sensors` returns component status
- [ ] Verify session triage PATCH/GET works
- [ ] Confirm JetStream subscription survives dashboard restart
