terraform {
  required_providers {
    datadog = {
      source  = "DataDog/datadog"
      version = "~> 3.39"
    }
  }
}

# ---- locals ----

locals {
  common_tags = [
    "env:${var.environment}",
    "team:platform",
    "managed-by:terraform",
  ]

  notification_channels = {
    oncall   = "@slack-paygrid-oncall @pagerduty-paygrid-api-prod"
    warnings = "@slack-paygrid-engineering"
  }
}

# ---- variables ----

variable "environment" {
  type    = string
  default = "production"
}

variable "notification_email" {
  type    = string
  default = "oncall@paygrid.dev"
}

# ---- Payment SLO ----

resource "datadog_service_level_objective" "payment_latency_slo" {
  name        = "Payment API Latency SLO"
  type        = "metric"
  description = "99% of payment requests should complete within 2 seconds"

  query {
    numerator   = "count:trace.fastapi.request{env:production,service:paygrid-api,resource_name:post_/v1/payments,@duration:<2000000000}"
    denominator = "count:trace.fastapi.request{env:production,service:paygrid-api,resource_name:post_/v1/payments}"
  }

  thresholds {
    timeframe = "30d"
    target    = 99.0
    warning   = 99.5
  }

  thresholds {
    timeframe = "7d"
    target    = 99.0
    warning   = 99.5
  }

  tags = local.common_tags
}

# ---- Payment Success Rate SLO ----

resource "datadog_service_level_objective" "payment_success_slo" {
  name        = "Payment Processing Success Rate"
  type        = "metric"
  description = "99.5% of payment attempts should succeed (excluding user errors)"

  query {
    numerator   = "count:trace.fastapi.request{env:production,service:paygrid-api,resource_name:post_/v1/payments,NOT http.status_code:422,NOT http.status_code:400}"
    denominator = "count:trace.fastapi.request{env:production,service:paygrid-api,resource_name:post_/v1/payments}"
  }

  thresholds {
    timeframe = "30d"
    target    = 99.5
    warning   = 99.7
  }

  tags = local.common_tags
}

# ---- Dashboard ----

resource "datadog_dashboard_json" "payment_operations" {
  dashboard = jsonencode({
    title       = "PayGrid - Payment Operations"
    description = "Real-time payment processing metrics and system health"
    layout_type = "ordered"
    widgets = [
      {
        definition = {
          title = "Payment Volume (last 24h)"
          type  = "timeseries"
          requests = [{
            queries = [{
              data_source = "metrics"
              query       = "sum:trace.fastapi.request.hits{env:production,service:paygrid-api,resource_name:post_/v1/payments}.as_count()"
              name        = "payment_requests"
            }]
            display_type = "bars"
          }]
        }
      },
      {
        definition = {
          title = "Payment Latency (P50 / P95 / P99)"
          type  = "timeseries"
          requests = [
            {
              queries = [{
                data_source = "metrics"
                query       = "p50:trace.fastapi.request{env:production,service:paygrid-api,resource_name:post_/v1/payments}"
                name        = "p50"
              }]
              display_type = "line"
            },
            {
              queries = [{
                data_source = "metrics"
                query       = "p95:trace.fastapi.request{env:production,service:paygrid-api,resource_name:post_/v1/payments}"
                name        = "p95"
              }]
              display_type = "line"
            },
            {
              queries = [{
                data_source = "metrics"
                query       = "p99:trace.fastapi.request{env:production,service:paygrid-api,resource_name:post_/v1/payments}"
                name        = "p99"
              }]
              display_type = "line"
            }
          ]
        }
      },
      {
        definition = {
          title = "Error Rate by Status Code"
          type  = "timeseries"
          requests = [{
            queries = [{
              data_source = "metrics"
              query       = "sum:trace.fastapi.request.errors{env:production,service:paygrid-api}.as_count().rollup(sum, 60)"
              name        = "errors"
            }]
            display_type = "bars"
          }]
        }
      },
      {
        definition = {
          title = "RDS Connections"
          type  = "timeseries"
          requests = [{
            queries = [{
              data_source = "metrics"
              query       = "avg:aws.rds.database_connections{dbinstanceidentifier:paygrid-prod-primary}"
              name        = "connections"
            }]
            display_type = "line"
            style = {
              line_type = "solid"
            }
          }]
          markers = [{
            value        = "y = 200"
            display_type = "error dashed"
            label        = "max_connections"
          }]
        }
      },
      {
        definition = {
          title = "Celery Queue Depths"
          type  = "timeseries"
          requests = [{
            queries = [{
              data_source = "metrics"
              query       = "avg:celery.queue.length{env:production} by {queue_name}"
              name        = "queue_depth"
            }]
            display_type = "area"
          }]
        }
      },
      {
        definition = {
          title = "Settlement Batch Processing"
          type  = "query_value"
          requests = [{
            queries = [{
              data_source = "metrics"
              query       = "sum:paygrid.settlements.processed{env:production}.as_count().rollup(sum, 86400)"
              name        = "settled_today"
            }]
            aggregator = "last"
          }]
          precision = 0
        }
      }
    ]
    notify_list = []
    reflow_type = "auto"
  })
}

# ---- Anomaly detection on payment volume ----

resource "datadog_monitor" "payment_volume_anomaly" {
  name    = "[PayGrid] Anomalous Payment Volume"
  type    = "query alert"
  message = <<-EOT
    Payment volume is outside expected bounds.

    This could indicate:
    - A merchant integration issue flooding the API
    - An outage causing zero traffic
    - Legitimate traffic spike (check if a large merchant onboarded)

    Dashboard: https://app.datadoghq.com/dashboard/pgd-payment-ops
    ${local.notification_channels.oncall}
  EOT

  query = "avg(last_1h):anomalies(sum:trace.fastapi.request.hits{env:production,service:paygrid-api,resource_name:post_/v1/payments}.as_count(), 'agile', 3, direction='both', interval=300, alert_window='last_30m', count_default_zero='true') >= 1"

  monitor_thresholds {
    critical          = 1
    critical_recovery = 0
  }

  tags = local.common_tags
}
