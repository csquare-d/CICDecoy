# Elastic Stack Exemplar Deployment

This guide walks through running CI/CDecoy with Elasticsearch and Kibana as the
primary event viewer, replacing (or supplementing) the built-in dashboard. It
demonstrates that CI/CDecoy's value lives in the decoy infrastructure and CTI
enrichment pipeline, not in any particular UI. Your SOC can plug CI/CDecoy into
whatever tooling it already operates.

## Prerequisites

- Docker Engine 24+ and Docker Compose v2
- 4 GB of free RAM (Elasticsearch needs ~1 GB, Kibana ~512 MB, plus the CI/CDecoy stack)
- Ports 9200, 5601, 2222, 8888, and 4222 available

## 1. Start the stack

```bash
docker compose -f docker-compose.yaml -f docker-compose.elastic.yaml up -d
```

This launches the full CI/CDecoy stack (NATS, TimescaleDB, decoys, CTI pipeline,
built-in dashboard) **plus** Elasticsearch, Kibana, and two SIEM forwarder
instances.

## 2. Run the setup script

```bash
chmod +x scripts/setup-elastic.sh
./scripts/setup-elastic.sh
```

The script waits for Elasticsearch and Kibana to become healthy, then:

1. Creates the `cicdecoy` index template with correct field mappings
2. Creates the `cicdecoy-events` and `cicdecoy-raw` indices
3. Imports pre-built Kibana saved objects (index patterns, dashboard, visualizations)

## 3. Generate traffic

SSH into the Tier 2 decoy:

```bash
ssh admin@localhost -p 2222
```

Password: `admin123`. Run a few commands, poke around, then disconnect.

Probe the HTTP decoy:

```bash
curl http://localhost:8888
curl http://localhost:8888/wp-admin
curl http://localhost:8888/phpmyadmin
```

Each interaction generates events that flow through NATS to both the CTI
enrichment pipeline and the SIEM forwarders.

## 4. Open Kibana

Navigate to http://localhost:5601 in your browser.

Go to **Analytics > Dashboards** and open **CI/CDecoy Overview**.

The dashboard shows nine panels covering event timelines, attacker IPs, MITRE
technique distribution, severity breakdowns, decoy activity, honeytoken triggers,
session durations, and a recent events table.

## 5. Understanding the two indices

The deployment runs two SIEM forwarder instances to demonstrate the dual-path
architecture described in the SIEM Forwarding Specification:

**cicdecoy-events** receives enriched events from the CTI pipeline. These events
include GeoIP resolution, MITRE ATT&CK technique mappings, threat feed
correlations, and reclassified severity. This is the index the dashboard
visualizations query by default.

**cicdecoy-raw** receives normalized events directly from decoy adapters, before
any enrichment. These events conform to the Common Event Schema but lack GeoIP,
MITRE, and threat feed fields. This path offers the lowest latency from decoy
interaction to SIEM visibility and is useful for teams that perform their own
enrichment inside the SIEM.

Each forwarder instance uses a different NATS consumer name, so both receive
their own independent copy of events without interfering with each other or with
the CTI pipeline's consumers.

## 6. Building custom visualizations

From Kibana:

1. Go to **Analytics > Discover** and select the `cicdecoy-events` index pattern
2. Explore the available fields in the left sidebar
3. Use **Analytics > Lens** to build new visualizations and add them to the dashboard

Useful fields for custom views:

- `mitre_techniques` (keyword, multi-valued) for ATT&CK coverage analysis
- `geo.country_iso` / `geo.as_org` for geographic breakdowns
- `tool_signatures` for tool identification trends
- `session_duration_ms` for engagement depth analysis
- `threat_feeds` (object) for threat intelligence correlation

## 7. The dashboard is optional

The built-in CI/CDecoy dashboard (port 8080) continues to run alongside Kibana.
You can disable it by not including the `dashboard` service in your compose
command, or by overriding it in the elastic overlay:

```bash
docker compose -f docker-compose.yaml -f docker-compose.elastic.yaml up -d \
  --scale dashboard=0
```

CI/CDecoy's pipeline produces structured events on NATS. The SIEM forwarder
ships them wherever your SOC needs them. The built-in dashboard is a convenience
for small deployments, not a requirement.

## 8. Teardown

```bash
docker compose -f docker-compose.yaml -f docker-compose.elastic.yaml down -v
```

The `-v` flag removes the Elasticsearch data volume. Omit it to preserve indexed
events across restarts.
