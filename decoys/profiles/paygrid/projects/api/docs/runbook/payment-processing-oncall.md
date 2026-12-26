# Payment Processing On-Call Runbook

**Service:** paygrid-api
**PagerDuty escalation policy:** PayGrid API Production
**Slack channel:** #paygrid-oncall (alerts), #paygrid-engineering (discussion)
**Primary dashboard:** https://app.datadoghq.com/dashboard/pgd-payment-ops

## Alert: Payment API P99 Latency > 2s

### Symptoms
- PagerDuty fires "[PayGrid] Payment API P99 Latency > 2s"
- Merchants may report slow payment creation
- Dashboard shows elevated latency in the "Payment Latency (P50/P95/P99)" widget

### Diagnosis

1. Check if the latency is isolated to payments or affects all endpoints:
   ```
   # In Datadog APM -> Services -> paygrid-api -> check per-endpoint latency
   ```

2. Check RDS connection pool:
   ```
   # Dashboard: https://app.datadoghq.com/dashboard/pgd-db-connections
   # If connections > 160 (80% of max 200), that is likely the cause
   ```

3. Check Stripe API latency:
   ```
   # Datadog APM traces -> filter by service:paygrid-api -> look at Stripe spans
   # Also check https://status.stripe.com
   ```

4. Check pod resource usage:
   ```bash
   kubectl top pods -n paygrid-prod -l app=paygrid-api
   ```

5. Check for recent deployments:
   ```bash
   kubectl rollout history deployment/paygrid-api -n paygrid-prod
   ```

### Common fixes

- **DB connection exhaustion:** Scale down API replicas temporarily if pool is saturated, or increase `DB_POOL_SIZE` (requires restart). Check for long-running queries:
  ```sql
  SELECT pid, now() - query_start AS duration, query
  FROM pg_stat_activity
  WHERE state = 'active' AND query_start < now() - interval '10 seconds'
  ORDER BY duration DESC;
  ```

- **Stripe degradation:** Nothing we can do except wait. Post in #paygrid-oncall that Stripe is degraded. If severe, consider enabling the circuit breaker (set `STRIPE_CIRCUIT_BREAKER=true` in configmap -- this will return 503 to callers instead of timing out).

- **High CPU on pods:** The HPA should handle this, but if it is not scaling fast enough:
  ```bash
  kubectl scale deployment/paygrid-api -n paygrid-prod --replicas=6
  ```

---

## Alert: Payment Error Rate > 5%

### Symptoms
- PagerDuty fires "[PayGrid] Payment Error Rate > 5%"
- Sentry may show a spike in new issues
- Merchants report failed payments

### Diagnosis

1. Open Sentry and filter by the last 15 minutes:
   https://paygrid.sentry.io/issues/?project=paygrid-api&sort=date

2. Check if errors are 4xx (client) or 5xx (server):
   ```
   # Datadog APM -> paygrid-api -> Errors tab -> group by http.status_code
   ```

3. If 5xx -- check pod logs:
   ```bash
   kubectl logs -n paygrid-prod -l app=paygrid-api --tail=100 | grep ERROR
   ```

4. If errors correlate with a deploy, check the diff:
   ```bash
   kubectl rollout history deployment/paygrid-api -n paygrid-prod
   # Look at the most recent revision, compare image tags
   ```

### Common fixes

- **Bad deployment:** Roll back immediately:
  ```bash
  kubectl rollout undo deployment/paygrid-api -n paygrid-prod
  ```
  Then post in #paygrid-engineering with the failing revision.

- **Stripe key rotation gone wrong:** Check if `STRIPE_SECRET_KEY` in AWS Secrets Manager matches what Stripe dashboard shows. If rotated, trigger ExternalSecret refresh:
  ```bash
  kubectl annotate externalsecret paygrid-api-secrets -n paygrid-prod force-sync=$(date +%s) --overwrite
  ```

- **Merchant sending bad data:** If errors are 422s from one merchant, it is not an incident. Reach out to the merchant via their account manager.

---

## Alert: Celery Queue Depth > 500

### Symptoms
- Webhook deliveries falling behind
- Merchants report not receiving webhooks

### Diagnosis

1. Check worker pod status:
   ```bash
   kubectl get pods -n paygrid-prod -l app=paygrid-worker
   ```

2. Check for OOM kills:
   ```bash
   kubectl get events -n paygrid-prod --field-selector reason=OOMKilled --sort-by='.lastTimestamp'
   ```

3. Check Redis memory:
   https://app.datadoghq.com/dashboard/pgd-redis-overview

### Common fixes

- **Workers crashed:** Restart them:
  ```bash
  kubectl rollout restart deployment/paygrid-worker -n paygrid-prod
  ```

- **Redis at memory limit:** Check ElastiCache metrics. If evictions are happening, we need to scale the node. This requires a Terraform change in `infrastructure/modules/redis/`.

- **Merchant endpoint down:** If one merchant's endpoint is timing out and backing up the queue, temporarily disable their webhook:
  ```sql
  UPDATE webhook_subscriptions SET is_active = false WHERE merchant_id = '<id>';
  ```
  Then notify the merchant's account manager.

---

## Escalation

| Severity | Action | Who |
|----------|--------|-----|
| SEV3 | Post in #paygrid-oncall, investigate | On-call engineer |
| SEV2 | Page secondary on-call if primary cannot resolve in 15min | On-call + engineering lead |
| SEV1 | Page CTO (Sarah Kim), notify all of #paygrid-engineering | Full team |

SEV1 criteria: Complete payment processing outage, data integrity issue, or security incident.

## Useful links

- Datadog payment dashboard: https://app.datadoghq.com/dashboard/pgd-payment-ops
- Datadog DB connections: https://app.datadoghq.com/dashboard/pgd-db-connections
- Datadog Redis overview: https://app.datadoghq.com/dashboard/pgd-redis-overview
- Sentry: https://paygrid.sentry.io/issues/?project=paygrid-api
- Stripe dashboard: https://dashboard.stripe.com
- Stripe status: https://status.stripe.com
- PagerDuty service: https://paygrid.pagerduty.com/services/P3XGRID
- ArgoCD: https://argocd.internal.paygrid.dev/applications/paygrid-api-prod
- AWS RDS console: https://us-west-2.console.aws.amazon.com/rds/home?region=us-west-2
