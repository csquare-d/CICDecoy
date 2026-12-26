#!/usr/bin/env bash
set -euo pipefail

ES_URL="${ES_URL:-http://localhost:9200}"
KIBANA_URL="${KIBANA_URL:-http://localhost:5601}"
TEMPLATE_FILE="config/elastic/index-template.json"
KIBANA_EXPORT="config/kibana/export.ndjson"
MAX_WAIT=120

printf "Waiting for Elasticsearch at %s " "$ES_URL"
elapsed=0
until curl -sf "${ES_URL}/_cluster/health" > /dev/null 2>&1; do
  if [ "$elapsed" -ge "$MAX_WAIT" ]; then
    printf "\nElasticsearch did not become healthy within %ds\n" "$MAX_WAIT"
    exit 1
  fi
  printf "."
  sleep 2
  elapsed=$((elapsed + 2))
done
printf " ready\n"

printf "Creating index template: cicdecoy\n"
curl -sf -X PUT "${ES_URL}/_index_template/cicdecoy" \
  -H "Content-Type: application/json" \
  -d @"${TEMPLATE_FILE}"
printf "\n"

printf "Creating index: cicdecoy-events\n"
curl -sf -X PUT "${ES_URL}/cicdecoy-events" 2>/dev/null || true
printf "\n"

printf "Creating index: cicdecoy-raw\n"
curl -sf -X PUT "${ES_URL}/cicdecoy-raw" 2>/dev/null || true
printf "\n"

printf "Waiting for Kibana at %s " "$KIBANA_URL"
elapsed=0
until curl -sf "${KIBANA_URL}/api/status" > /dev/null 2>&1; do
  if [ "$elapsed" -ge "$MAX_WAIT" ]; then
    printf "\nKibana did not become healthy within %ds\n" "$MAX_WAIT"
    exit 1
  fi
  printf "."
  sleep 3
  elapsed=$((elapsed + 3))
done
printf " ready\n"

printf "Importing Kibana saved objects\n"
curl -sf -X POST "${KIBANA_URL}/api/saved_objects/_import?overwrite=true" \
  -H "kbn-xsrf: true" \
  --form file=@"${KIBANA_EXPORT}"
printf "\n"

printf "\n"
printf "Setup complete.\n"
printf "\n"
printf "  Elasticsearch:  %s\n" "$ES_URL"
printf "  Kibana:         %s\n" "$KIBANA_URL"
printf "  Dashboard:      %s/app/dashboards#/view/dashboard-cicdecoy-overview\n" "$KIBANA_URL"
printf "\n"
printf "Indices:\n"
printf "  cicdecoy-events  Enriched events from the CTI pipeline\n"
printf "  cicdecoy-raw     Normalized events directly from decoy adapters\n"
printf "\n"
printf "Generate traffic:\n"
printf "  ssh admin@localhost -p 2222   (password: admin123)\n"
printf "  curl http://localhost:8888\n"
