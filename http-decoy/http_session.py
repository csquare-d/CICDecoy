"""
CI/CDecoy — HTTP Session Tracking

Tracks attacker sessions via signed cookies using itsdangerous.
Each session records source IP, user-agent, request count, and
any credentials submitted through login portals.
"""

import asyncio
import hashlib
import ipaddress
import secrets
import time
import uuid
from datetime import UTC, datetime

from fastapi import Request, Response
from itsdangerous import BadSignature, URLSafeSerializer

try:
    from metrics import ACTIVE_SESSIONS, CREDENTIALS_STORED, SESSION_DURATION
except ImportError:
    ACTIVE_SESSIONS = None
    CREDENTIALS_STORED = None
    SESSION_DURATION = None  # Tests may not have metrics available


def _fingerprint(value: str) -> str:
    """One-way fingerprint for credential correlation. Not password storage."""
    return hashlib.sha256(value.encode()).hexdigest()  # codeql[py/weak-sensitive-data-hashing]


COOKIE_NAME = "_sess"
COOKIE_MAX_AGE = 86400  # 24 hours
# Worst case: MAX_SESSIONS (10,000) × 1,000 credentials/session
# Each credential ~200 bytes → ~2GB. Add a global credential cap.
MAX_SESSIONS = 10_000
_GLOBAL_CREDENTIAL_CAP = 500_000
MAX_SESSIONS_PER_IP = 50
SESSION_TTL = 86400  # evict sessions idle for > 24 hours


class SessionTracker:
    """Track attacker sessions via signed cookies."""

    def __init__(self, secret: str):
        self._signer = URLSafeSerializer(secret)
        self._sessions: dict[str, dict] = {}
        self._last_activity: dict[str, float] = {}
        self._created_at: dict[str, float] = {}
        self._sessions_per_ip: dict[str, int] = {}
        self._total_credentials: int = 0
        self._lock = asyncio.Lock()

    async def get_or_create_session(self, request: Request) -> tuple[str, dict]:
        """Return (session_id, session_data). Creates new if none exists."""
        async with self._lock:
            # Periodically evict stale sessions to prevent memory leak
            self._evict_stale()

            # Extract source IP early so it's available for session validation.
            # X-Forwarded-For first, with format validation.
            source_ip = request.client.host if request.client else "unknown"
            forwarded = request.headers.get("x-forwarded-for")
            if forwarded:
                ip = forwarded.split(",")[0].strip()
                try:
                    ipaddress.ip_address(ip)
                    source_ip = ip
                except ValueError:
                    pass  # Ignore invalid IPs in forwarded header

            session_id = self._extract_session_id(request)

            if session_id and session_id in self._sessions:
                session = self._sessions[session_id]
                # Validate source IP matches original session creator to
                # prevent session fixation attacks.
                if session.get("source_ip") != source_ip:
                    # IP mismatch — fall through to create a new session
                    session_id = None
                else:
                    self._last_activity[session_id] = time.monotonic()
                    return session_id, session

            # Create a new session
            session_id = uuid.uuid4().hex[:12]

            # Enforce global session limit before creating new sessions
            if len(self._sessions) >= MAX_SESSIONS:
                self._evict_stale()
                if len(self._sessions) >= MAX_SESSIONS:
                    # Still at capacity after eviction — store a rate-limited
                    # session so credential recording and events still work.
                    session_data = {
                        "session_id": session_id,
                        "source_ip": source_ip,
                        "user_agent": request.headers.get("user-agent", "")[:512],
                        "started": datetime.now(UTC).isoformat(),
                        "requests": 0,
                        "seen": False,
                        "credentials_submitted": [],
                        "_rate_limited": True,
                    }
                    self._sessions[session_id] = session_data
                    self._last_activity[session_id] = time.monotonic()
                    self._created_at[session_id] = time.monotonic()
                    return session_id, session_data

            # Enforce per-IP session limit
            if self._sessions_per_ip.get(source_ip, 0) >= MAX_SESSIONS_PER_IP:
                # Store a rate-limited session so credential recording and
                # events still work — rate-limited sessions are still
                # valuable intelligence.
                session_data = {
                    "session_id": session_id,
                    "source_ip": source_ip,
                    "user_agent": request.headers.get("user-agent", "")[:512],
                    "started": datetime.now(UTC).isoformat(),
                    "requests": 0,
                    "seen": False,
                    "credentials_submitted": [],
                    "_rate_limited": True,
                }
                self._sessions[session_id] = session_data
                self._last_activity[session_id] = time.monotonic()
                self._created_at[session_id] = time.monotonic()
                self._sessions_per_ip[source_ip] = self._sessions_per_ip.get(source_ip, 0) + 1
                return session_id, session_data

            session_data = {
                "session_id": session_id,
                "source_ip": source_ip,
                "user_agent": request.headers.get("user-agent", "")[:512],
                "started": datetime.now(UTC).isoformat(),
                "requests": 0,
                "seen": False,
                "credentials_submitted": [],
            }
            self._sessions[session_id] = session_data
            self._last_activity[session_id] = time.monotonic()
            self._created_at[session_id] = time.monotonic()
            self._sessions_per_ip[source_ip] = self._sessions_per_ip.get(source_ip, 0) + 1
            if ACTIVE_SESSIONS is not None:
                ACTIVE_SESSIONS.set(len(self._sessions))
            return session_id, session_data

    def set_cookie(self, response: Response, session_id: str) -> Response:
        """Set the session cookie on the response."""
        signed = self._signer.dumps(session_id)
        response.set_cookie(
            key=COOKIE_NAME,
            value=signed,
            max_age=COOKIE_MAX_AGE,
            httponly=True,
            secure=True,
            samesite="lax",
            path="/",
        )
        return response

    async def record_credential(self, session_id: str, username: str, password: str, portal: str):
        """Record a credential submission for the given session."""
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return
            if len(session["credentials_submitted"]) >= 1000:
                return  # Cap at 1000 credentials per session
            if self._total_credentials >= _GLOBAL_CREDENTIAL_CAP:
                return  # Global credential cap reached
            session["credentials_submitted"].append(
                {
                    "username": username,
                    # Intentional: SHA-256 for honeypot credential fingerprinting, not password storage.
                    "password_sha256": _fingerprint(password),
                    "portal": portal,
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            )
            self._total_credentials += 1
            if CREDENTIALS_STORED is not None:
                CREDENTIALS_STORED.set(self._total_credentials)

    async def mark_seen(self, session_id: str) -> bool:
        """Mark session as seen. Returns True if this was the FIRST time (was unseen)."""
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return False
            if session.get("seen"):
                return False
            session["seen"] = True
            return True

    async def record_request(self, session_id: str):
        """Increment the request counter for a session."""
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is not None:
                session["requests"] += 1

    async def store_csrf_token(self, session_id: str, token: str) -> None:
        """Store a CSRF token in the session data."""
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is not None:
                session["_csrf_token"] = token

    async def validate_csrf_token(self, session_id: str, token: str) -> bool:
        """Validate a CSRF token using constant-time comparison.

        Returns False if the session is not found or the token doesn't match.
        After successful validation the token is consumed so it cannot be
        replayed; the next page load will generate a fresh one.
        """
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return False
            stored = session.get("_csrf_token")
            if stored is None:
                return False
            valid = secrets.compare_digest(stored, token)
            if valid:
                # Invalidate token after use — next page load generates a fresh one
                del session["_csrf_token"]
            return valid

    @property
    def active_sessions(self) -> int:
        """Return the number of tracked sessions.

        Note: len() on dict is atomic under CPython's GIL, so no lock needed
        for this read-only property.
        """
        return len(self._sessions)

    def _evict_stale(self):
        """Remove sessions that have been idle longer than SESSION_TTL."""
        now = time.monotonic()
        stale = [sid for sid, last in self._last_activity.items() if now - last > SESSION_TTL]
        for sid in stale:
            created = self._created_at.get(sid)
            if SESSION_DURATION is not None and created is not None:
                SESSION_DURATION.observe(now - created)
            # Read IP BEFORE popping the session
            session = self._sessions.get(sid)
            source_ip = session.get("source_ip") if session else None
            self._sessions.pop(sid, None)
            self._last_activity.pop(sid, None)
            self._created_at.pop(sid, None)
            # Decrement IP counter using saved IP
            if source_ip and source_ip in self._sessions_per_ip:
                self._sessions_per_ip[source_ip] -= 1
                if self._sessions_per_ip[source_ip] <= 0:
                    del self._sessions_per_ip[source_ip]

        # Hard cap: if still over limit, drop oldest sessions
        if len(self._sessions) > MAX_SESSIONS:
            by_age = sorted(self._last_activity, key=self._last_activity.get)
            to_drop = len(self._sessions) - MAX_SESSIONS
            for sid in by_age[:to_drop]:
                created = self._created_at.get(sid)
                if SESSION_DURATION is not None and created is not None:
                    SESSION_DURATION.observe(now - created)
                # Read IP BEFORE popping the session
                session = self._sessions.get(sid)
                source_ip = session.get("source_ip") if session else None
                self._sessions.pop(sid, None)
                self._last_activity.pop(sid, None)
                self._created_at.pop(sid, None)
                # Decrement IP counter using saved IP
                if source_ip and source_ip in self._sessions_per_ip:
                    self._sessions_per_ip[source_ip] -= 1
                    if self._sessions_per_ip[source_ip] <= 0:
                        del self._sessions_per_ip[source_ip]

        if ACTIVE_SESSIONS is not None:
            ACTIVE_SESSIONS.set(len(self._sessions))

    def _decrement_ip_count(self, session_id: str) -> None:
        """Decrement the per-IP session counter when a session is evicted."""
        session = self._sessions.get(session_id)
        if session:
            ip = session.get("source_ip")
            if ip and ip in self._sessions_per_ip:
                self._sessions_per_ip[ip] -= 1
                if self._sessions_per_ip[ip] <= 0:
                    del self._sessions_per_ip[ip]

    def _extract_session_id(self, request: Request) -> str | None:
        """Try to extract and verify a session ID from the request cookie."""
        cookie = request.cookies.get(COOKIE_NAME)
        if not cookie:
            return None
        try:
            session_id = self._signer.loads(cookie)
            if isinstance(session_id, str) and session_id in self._sessions:
                return session_id
        except BadSignature:
            pass
        return None
