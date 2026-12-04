"""
CI/CDecoy -- IOC Correlator Tests

Tests for cti/ioc_correlator.py: IOCCorrelator class covering
IOC extraction, sighting tracking across sessions, threshold alerting,
one-shot alert semantics, and LRU eviction at MAX_SIGHTINGS entries.
"""

from unittest.mock import AsyncMock, MagicMock

import pytest
from conftest import MockAsyncpgPool
from ioc_correlator import MAX_SIGHTINGS, IOCCorrelator

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_event(
    source_ip="198.51.100.42",
    session_id="sess-001",
    decoy_name="ssh-decoy-01",
    password_hash="",
    key_fingerprint="",
    tool_signatures=None,
):
    """Build a minimal enriched event dict for the correlator."""
    data = {}
    if password_hash:
        data["password_hash"] = password_hash
    if key_fingerprint:
        data["key_fingerprint"] = key_fingerprint
    return {
        "source_ip": source_ip,
        "session_id": session_id,
        "decoy_name": decoy_name,
        "data": data,
        "tool_signatures": tool_signatures or [],
    }


def _make_pool():
    """Create a mock asyncpg pool that accepts execute calls."""
    return MockAsyncpgPool()


# =========================================================================
# 1. IOC extraction
# =========================================================================


class TestIOCExtraction:
    def test_extracts_source_ip(self):
        correlator = IOCCorrelator(pool=_make_pool())
        event = _make_event(source_ip="1.2.3.4")
        iocs = correlator._extract_iocs(event)
        assert ("1.2.3.4", "ip") in iocs

    def test_skips_loopback_ip(self):
        correlator = IOCCorrelator(pool=_make_pool())
        event = _make_event(source_ip="127.0.0.1")
        iocs = correlator._extract_iocs(event)
        ip_iocs = [(v, t) for v, t in iocs if t == "ip"]
        assert len(ip_iocs) == 0

    def test_skips_ipv6_loopback(self):
        correlator = IOCCorrelator(pool=_make_pool())
        event = _make_event(source_ip="::1")
        iocs = correlator._extract_iocs(event)
        ip_iocs = [(v, t) for v, t in iocs if t == "ip"]
        assert len(ip_iocs) == 0

    def test_extracts_password_hash(self):
        correlator = IOCCorrelator(pool=_make_pool())
        event = _make_event(password_hash="sha256:abc123")
        iocs = correlator._extract_iocs(event)
        assert ("sha256:abc123", "credential") in iocs

    def test_extracts_key_fingerprint(self):
        correlator = IOCCorrelator(pool=_make_pool())
        event = _make_event(key_fingerprint="SHA256:abc123xyz")
        iocs = correlator._extract_iocs(event)
        assert ("SHA256:abc123xyz", "credential") in iocs

    def test_extracts_tool_signatures(self):
        correlator = IOCCorrelator(pool=_make_pool())
        event = _make_event(tool_signatures=["Nmap", "Metasploit"])
        iocs = correlator._extract_iocs(event)
        assert ("Nmap", "tool") in iocs
        assert ("Metasploit", "tool") in iocs

    def test_skips_empty_tool_signatures(self):
        correlator = IOCCorrelator(pool=_make_pool())
        event = _make_event(tool_signatures=["", None, "Nmap"])
        iocs = correlator._extract_iocs(event)
        tool_iocs = [(v, t) for v, t in iocs if t == "tool"]
        assert len(tool_iocs) == 1
        assert ("Nmap", "tool") in tool_iocs

    def test_no_session_id_returns_empty(self):
        correlator = IOCCorrelator(pool=_make_pool())
        event = _make_event(session_id="")
        iocs = correlator._extract_iocs(event)
        # _extract_iocs itself still returns IOCs, but track() will bail
        assert len(iocs) >= 1  # IP is still extracted

    def test_missing_data_field(self):
        correlator = IOCCorrelator(pool=_make_pool())
        event = {"source_ip": "1.2.3.4", "session_id": "sess-1", "decoy_name": "d1", "tool_signatures": []}
        iocs = correlator._extract_iocs(event)
        assert ("1.2.3.4", "ip") in iocs


# =========================================================================
# 2. Sighting tracking across sessions
# =========================================================================


class TestSightingTracking:
    @pytest.mark.asyncio
    async def test_first_sighting_no_alert(self):
        correlator = IOCCorrelator(pool=_make_pool(), alert_threshold=2)
        event = _make_event(source_ip="1.2.3.4", session_id="sess-1")
        correlations = await correlator.track(event)
        assert correlations == []

    @pytest.mark.asyncio
    async def test_same_session_no_alert(self):
        correlator = IOCCorrelator(pool=_make_pool(), alert_threshold=2)
        event1 = _make_event(source_ip="1.2.3.4", session_id="sess-1")
        event2 = _make_event(source_ip="1.2.3.4", session_id="sess-1")
        await correlator.track(event1)
        correlations = await correlator.track(event2)
        # Same session, so session_count stays at 1 -> no threshold crossing
        assert correlations == []

    @pytest.mark.asyncio
    async def test_two_sessions_triggers_alert(self):
        correlator = IOCCorrelator(pool=_make_pool(), alert_threshold=2)
        event1 = _make_event(source_ip="1.2.3.4", session_id="sess-1")
        event2 = _make_event(source_ip="1.2.3.4", session_id="sess-2")
        await correlator.track(event1)
        correlations = await correlator.track(event2)
        assert len(correlations) == 1
        assert correlations[0]["ioc_type"] == "ip"
        assert correlations[0]["ioc_value"] == "1.2.3.4"
        assert correlations[0]["session_count"] == 2
        assert correlations[0]["cross_session"] is True

    @pytest.mark.asyncio
    async def test_two_decoys_triggers_alert(self):
        correlator = IOCCorrelator(pool=_make_pool(), alert_threshold=2)
        event1 = _make_event(source_ip="1.2.3.4", session_id="sess-1", decoy_name="decoy-A")
        event2 = _make_event(source_ip="1.2.3.4", session_id="sess-1", decoy_name="decoy-B")
        await correlator.track(event1)
        correlations = await correlator.track(event2)
        assert len(correlations) == 1
        assert correlations[0]["cross_decoy"] is True


# =========================================================================
# 3. Threshold alerting — triggers at N+ sessions
# =========================================================================


class TestThresholdAlerting:
    @pytest.mark.asyncio
    async def test_threshold_3_requires_3_sessions(self):
        correlator = IOCCorrelator(pool=_make_pool(), alert_threshold=3)
        for i in range(2):
            corrs = await correlator.track(_make_event(source_ip="1.2.3.4", session_id=f"sess-{i}"))
            assert corrs == []

        corrs = await correlator.track(_make_event(source_ip="1.2.3.4", session_id="sess-2"))
        assert len(corrs) == 1
        assert corrs[0]["session_count"] == 3

    @pytest.mark.asyncio
    async def test_correlation_contains_required_fields(self):
        correlator = IOCCorrelator(pool=_make_pool(), alert_threshold=2)
        await correlator.track(_make_event(session_id="sess-1"))
        corrs = await correlator.track(_make_event(session_id="sess-2"))
        assert len(corrs) == 1
        c = corrs[0]
        assert "correlation_id" in c
        assert "ioc_type" in c
        assert "ioc_value" in c
        assert "session_count" in c
        assert "decoy_count" in c
        assert "sessions" in c
        assert "decoys" in c
        assert "first_seen" in c
        assert "last_seen" in c
        assert "cross_session" in c
        assert "cross_decoy" in c


# =========================================================================
# 4. One-shot alerting — doesn't re-alert for same IOC
# =========================================================================


class TestOneShotAlerting:
    @pytest.mark.asyncio
    async def test_no_duplicate_alerts(self):
        correlator = IOCCorrelator(pool=_make_pool(), alert_threshold=2)
        await correlator.track(_make_event(session_id="sess-1"))
        corrs1 = await correlator.track(_make_event(session_id="sess-2"))
        assert len(corrs1) == 1

        # Third session should NOT re-alert
        corrs2 = await correlator.track(_make_event(session_id="sess-3"))
        assert corrs2 == []

    @pytest.mark.asyncio
    async def test_different_iocs_alert_independently(self):
        correlator = IOCCorrelator(pool=_make_pool(), alert_threshold=2)

        # Track IP A across 2 sessions
        await correlator.track(_make_event(source_ip="1.1.1.1", session_id="sess-1"))
        corrs_a = await correlator.track(_make_event(source_ip="1.1.1.1", session_id="sess-2"))
        assert len(corrs_a) == 1

        # Track IP B across 2 sessions
        await correlator.track(_make_event(source_ip="2.2.2.2", session_id="sess-3"))
        corrs_b = await correlator.track(_make_event(source_ip="2.2.2.2", session_id="sess-4"))
        assert len(corrs_b) == 1
        assert corrs_b[0]["ioc_value"] == "2.2.2.2"


# =========================================================================
# 5. LRU eviction at MAX_SIGHTINGS entries
# =========================================================================


class TestLRUEviction:
    @pytest.mark.asyncio
    async def test_eviction_at_capacity(self):
        correlator = IOCCorrelator(pool=_make_pool(), alert_threshold=999)

        # Fill to capacity
        for i in range(MAX_SIGHTINGS):
            await correlator.track(
                _make_event(source_ip=f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}", session_id=f"sess-{i}")
            )
        assert len(correlator._sightings) == MAX_SIGHTINGS

        # Add one more — should evict the oldest
        await correlator.track(_make_event(source_ip="99.99.99.99", session_id="sess-new"))
        assert len(correlator._sightings) == MAX_SIGHTINGS
        assert "ip:99.99.99.99" in correlator._sightings

    @pytest.mark.asyncio
    async def test_evicted_ioc_alert_state_cleared(self):
        """When an IOC is evicted from sightings, its alerted state
        should also be cleared so it can alert again if re-seen."""
        correlator = IOCCorrelator(pool=_make_pool(), alert_threshold=2)

        # Create an IOC and trigger its alert
        await correlator.track(_make_event(source_ip="1.2.3.4", session_id="sess-1"))
        corrs = await correlator.track(_make_event(source_ip="1.2.3.4", session_id="sess-2"))
        assert len(corrs) == 1
        assert "ip:1.2.3.4" in correlator._alerted

        # Now fill up the cache to force eviction of that IOC
        # (it's the oldest entry)
        for i in range(MAX_SIGHTINGS):
            await correlator.track(
                _make_event(source_ip=f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}", session_id=f"sess-fill-{i}")
            )

        # The 1.2.3.4 IOC should have been evicted
        assert "ip:1.2.3.4" not in correlator._sightings
        # And its alert state should be cleared
        assert "ip:1.2.3.4" not in correlator._alerted


# =========================================================================
# 6. No session_id returns empty
# =========================================================================


class TestNoSessionID:
    @pytest.mark.asyncio
    async def test_missing_session_id_skips(self):
        correlator = IOCCorrelator(pool=_make_pool())
        event = _make_event(session_id="")
        correlations = await correlator.track(event)
        assert correlations == []


# =========================================================================
# 7. DB persistence
# =========================================================================


class TestDBPersistence:
    @pytest.mark.asyncio
    async def test_correlation_persisted_to_db(self):
        pool = _make_pool()
        correlator = IOCCorrelator(pool=pool, alert_threshold=2)

        await correlator.track(_make_event(session_id="sess-1"))
        corrs = await correlator.track(_make_event(session_id="sess-2"))
        assert len(corrs) == 1
        # The execute call on the mock conn should have been made

    @pytest.mark.asyncio
    async def test_db_failure_non_fatal(self):
        """DB errors during persist should not crash the correlator."""
        pool = MagicMock()
        conn = AsyncMock()
        conn.execute.side_effect = Exception("DB connection lost")

        ctx = AsyncMock()
        ctx.__aenter__ = AsyncMock(return_value=conn)
        ctx.__aexit__ = AsyncMock(return_value=False)
        pool.acquire.return_value = ctx

        correlator = IOCCorrelator(pool=pool, alert_threshold=2)

        await correlator.track(_make_event(session_id="sess-1"))
        # Should not raise even though DB is broken
        corrs = await correlator.track(_make_event(session_id="sess-2"))
        assert len(corrs) == 1
