"""
CI/CDecoy -- Cross-Session IOC Correlator

Tracks Indicators of Compromise (IPs, credentials, tool signatures) across
sessions and decoys.  When the same IOC appears in multiple sessions or on
multiple decoys it is a strong signal of a coordinated attack campaign.

Integration:
    from ioc_correlator import IOCCorrelator
    correlator = IOCCorrelator(pool)
    correlations = await correlator.track(enriched_event)
"""

import asyncio
import json
import logging
import uuid
from collections import OrderedDict
from datetime import UTC, datetime

from metrics import IOC_CORRELATIONS

logger = logging.getLogger("cicdecoy.ioc_correlator")

MAX_SIGHTINGS = 50_000


class IOCCorrelator:
    """Tracks IOCs (IPs, credentials, tools) across sessions and decoys.

    When the same IOC appears in multiple sessions/decoys, it's a strong
    indicator of a coordinated attack campaign.
    """

    def __init__(self, pool, alert_threshold: int = 2):
        self.pool = pool
        self.alert_threshold = alert_threshold
        self._lock = asyncio.Lock()
        # key = f"{ioc_type}:{ioc_value}"
        # value = {"sessions": set(), "decoys": set(),
        #          "first_seen": datetime, "last_seen": datetime}
        self._sightings: OrderedDict[str, dict] = OrderedDict()
        # Track which IOC keys have already fired a correlation alert
        # so we only emit once per IOC crossing the threshold.
        self._alerted: set[str] = set()

    async def track(self, event: dict) -> list[dict]:
        """Track IOCs from an enriched event.

        Returns a list of new correlation dicts for IOCs that just crossed
        the alert threshold (seen in >= alert_threshold distinct sessions
        or distinct decoys).
        """
        session_id = event.get("session_id", "")
        decoy_name = event.get("decoy_name", "unknown")
        if not session_id:
            return []

        iocs = self._extract_iocs(event)
        if not iocs:
            return []

        correlations: list[dict] = []
        now = datetime.now(UTC)

        async with self._lock:
            for ioc_value, ioc_type in iocs:
                key = f"{ioc_type}:{ioc_value}"

                if key not in self._sightings:
                    # Evict LRU if at capacity
                    if len(self._sightings) >= MAX_SIGHTINGS:
                        evicted_key, _ = self._sightings.popitem(last=False)
                        self._alerted.discard(evicted_key)

                    self._sightings[key] = {
                        "sessions": set(),
                        "decoys": set(),
                        "first_seen": now,
                        "last_seen": now,
                    }
                else:
                    # Move to end (most-recently-used)
                    self._sightings.move_to_end(key)

                entry = self._sightings[key]
                entry["last_seen"] = now
                entry["sessions"].add(session_id)
                entry["decoys"].add(decoy_name)

                # Check if this IOC just crossed the threshold and hasn't
                # already been alerted on.
                cross_session = len(entry["sessions"]) >= self.alert_threshold
                cross_decoy = len(entry["decoys"]) >= self.alert_threshold
                if (cross_session or cross_decoy) and key not in self._alerted:
                    self._alerted.add(key)
                    correlation = {
                        "correlation_id": str(uuid.uuid4()),
                        "ioc_type": ioc_type,
                        "ioc_value": ioc_value,
                        "session_count": len(entry["sessions"]),
                        "decoy_count": len(entry["decoys"]),
                        "sessions": sorted(entry["sessions"]),
                        "decoys": sorted(entry["decoys"]),
                        "first_seen": entry["first_seen"].isoformat(),
                        "last_seen": entry["last_seen"].isoformat(),
                        "cross_session": cross_session,
                        "cross_decoy": cross_decoy,
                    }
                    correlations.append(correlation)
                    IOC_CORRELATIONS.labels(ioc_type=ioc_type).inc()

        # Persist any new correlations to DB (outside the lock)
        for corr in correlations:
            try:
                await self._persist_correlation(
                    corr["ioc_value"],
                    corr["ioc_type"],
                    corr["sessions"],
                    corr["decoys"],
                    corr["first_seen"],
                    corr["last_seen"],
                )
            except Exception as e:
                logger.warning(
                    "Failed to persist IOC correlation %s:%s: %s",
                    corr["ioc_type"],
                    corr["ioc_value"],
                    e,
                )

        return correlations

    async def _persist_correlation(
        self,
        ioc: str,
        ioc_type: str,
        sessions: list[str],
        decoys: list[str],
        first_seen: str,
        last_seen: str,
    ) -> None:
        """Write a correlation record to the ioc_correlations table."""
        # Parse ISO timestamps back to datetime objects for asyncpg
        try:
            first_seen_dt = datetime.fromisoformat(first_seen)
        except (ValueError, TypeError):
            first_seen_dt = datetime.now(UTC)
        try:
            last_seen_dt = datetime.fromisoformat(last_seen)
        except (ValueError, TypeError):
            last_seen_dt = datetime.now(UTC)

        async with self.pool.acquire(timeout=10.0) as conn:
            await conn.execute(
                """
                INSERT INTO ioc_correlations (
                    ioc_value, ioc_type, session_ids, decoy_names,
                    session_count, decoy_count, first_seen, last_seen
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                ON CONFLICT (ioc_type, ioc_value) DO UPDATE SET
                    session_ids = EXCLUDED.session_ids,
                    decoy_names = EXCLUDED.decoy_names,
                    session_count = EXCLUDED.session_count,
                    decoy_count = EXCLUDED.decoy_count,
                    last_seen = EXCLUDED.last_seen
                """,
                ioc,
                ioc_type,
                json.dumps(sessions),
                json.dumps(decoys),
                len(sessions),
                len(decoys),
                first_seen_dt,
                last_seen_dt,
            )

    def _extract_iocs(self, event: dict) -> list[tuple[str, str]]:
        """Extract (ioc_value, ioc_type) pairs from an enriched event.

        IOC types:
          - ip: source IP address
          - credential: password hash or SSH key fingerprint
          - tool: offensive tool signature detected in the event
        """
        iocs: list[tuple[str, str]] = []

        # 1. Source IP
        source_ip = event.get("source_ip", "")
        if source_ip and source_ip not in ("127.0.0.1", "::1"):
            iocs.append((source_ip, "ip"))

        # 2. Credential indicators (password hash or key fingerprint)
        data = event.get("data") or event.get("raw_data") or {}
        if isinstance(data, dict):
            password_hash = data.get("password_hash") or data.get("password_sha256") or ""
            if password_hash:
                iocs.append((password_hash, "credential"))

            key_fingerprint = data.get("key_fingerprint", "")
            if key_fingerprint:
                iocs.append((key_fingerprint, "credential"))

        # 3. Tool signatures
        for tool in event.get("tool_signatures", []):
            if tool:
                iocs.append((tool, "tool"))

        return iocs
