from prometheus_client import Counter, Gauge, Histogram, Info

CONNECTIONS_TOTAL = Counter(
    "db_connections_total",
    "Total database connections",
    ["protocol"],
)

ACTIVE_SESSIONS = Gauge(
    "db_active_sessions",
    "Currently active database sessions",
    ["protocol"],
)

AUTH_ATTEMPTS = Counter(
    "db_auth_attempts_total",
    "Database authentication attempts",
    ["protocol", "result"],
)

QUERIES_TOTAL = Counter(
    "db_queries_total",
    "Total SQL queries received",
    ["protocol", "query_type"],
)

CREDENTIALS_CAPTURED = Counter(
    "db_credentials_captured_total",
    "Unique credentials captured",
    ["protocol"],
)

SESSION_DURATION = Histogram(
    "db_session_duration_seconds",
    "Database session duration",
    buckets=[1, 5, 10, 30, 60, 120, 300, 600, 1800, 3600],
)

EVENTS_DROPPED = Counter(
    "db_events_dropped_total",
    "Events dropped due to telemetry backpressure",
)

BUILD_INFO = Info(
    "db_server",
    "DB decoy server build info",
)
BUILD_INFO.info({"version": "0.1.0", "component": "db-decoy"})
