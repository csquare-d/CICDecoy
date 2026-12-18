"""
CI/CDecoy -- Threat Feed Enricher Tests

Tests for cti/threat_feeds.py: ThreatFeedEnricher class covering
LRU cache with TTL, private IP skipping, feed error handling,
threat score calculation, and httpx response mocking.
"""

import time
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import threat_feeds as tf
from threat_feeds import _MAX_CACHE_ENTRIES, ThreatFeedEnricher, _is_private_ip

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_enricher(**overrides):
    """Build a ThreatFeedEnricher with all feeds disabled by default."""
    with (
        patch.object(tf, "GREYNOISE_API_KEY", overrides.get("greynoise_key", "")),
        patch.object(tf, "ABUSE_CH_ENABLED", overrides.get("abusech", False)),
        patch.object(tf, "ALIENVAULT_OTX_API_KEY", overrides.get("otx_key", "")),
        patch.object(tf, "SHODAN_API_KEY", overrides.get("shodan_key", "")),
    ):
        enricher = ThreatFeedEnricher(pool=overrides.get("pool", None))
    return enricher


def _mock_response(status_code=200, json_data=None, text=""):
    """Build a fake httpx.Response."""
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status_code
    resp.json.return_value = json_data or {}
    resp.text = text
    resp.raise_for_status = MagicMock()
    if status_code >= 400 and status_code != 404:
        resp.raise_for_status.side_effect = httpx.HTTPStatusError(f"{status_code}", request=MagicMock(), response=resp)
    return resp


# =========================================================================
# 1. Private IP detection
# =========================================================================


class TestPrivateIPDetection:
    def test_private_10_network(self):
        assert _is_private_ip("10.0.0.1") is True

    def test_private_172_16(self):
        assert _is_private_ip("172.16.0.1") is True

    def test_private_192_168(self):
        assert _is_private_ip("192.168.1.100") is True

    def test_loopback(self):
        assert _is_private_ip("127.0.0.1") is True

    def test_link_local(self):
        assert _is_private_ip("169.254.1.1") is True

    def test_public_ip(self):
        assert _is_private_ip("8.8.8.8") is False

    def test_invalid_ip(self):
        assert _is_private_ip("not-an-ip") is False

    def test_empty_string(self):
        assert _is_private_ip("") is False


# =========================================================================
# 2. LRU Cache — insert, hit, miss, eviction, TTL expiry
# =========================================================================


class TestLRUCache:
    def test_cache_insert_and_hit(self):
        enricher = _make_enricher()
        enricher._cache_result("ip:1.2.3.4", {"threat_score": 50})
        result = enricher._is_cached("ip:1.2.3.4")
        assert result is not None
        assert result["threat_score"] == 50

    def test_cache_miss(self):
        enricher = _make_enricher()
        result = enricher._is_cached("ip:9.9.9.9")
        assert result is None

    def test_cache_ttl_expiry(self):
        enricher = _make_enricher()
        enricher._cache_ttl = 1  # 1 second TTL
        enricher._cache_result("ip:1.2.3.4", {"threat_score": 50})

        # Manually expire the entry
        key = "ip:1.2.3.4"
        result, _ = enricher._cache[key]
        enricher._cache[key] = (result, time.monotonic() - 10)

        assert enricher._is_cached("ip:1.2.3.4") is None
        # Entry should be removed after expiry check
        assert "ip:1.2.3.4" not in enricher._cache

    def test_cache_eviction_at_capacity(self):
        enricher = _make_enricher()
        # Fill cache to capacity
        for i in range(_MAX_CACHE_ENTRIES):
            enricher._cache_result(f"ip:{i}", {"i": i})
        assert len(enricher._cache) == _MAX_CACHE_ENTRIES

        # Adding one more should evict the oldest
        enricher._cache_result("ip:new", {"new": True})
        assert len(enricher._cache) == _MAX_CACHE_ENTRIES
        # First entry should be evicted
        assert "ip:0" not in enricher._cache
        assert "ip:new" in enricher._cache

    def test_cache_hit_moves_to_end(self):
        enricher = _make_enricher()
        enricher._cache_result("ip:A", {"a": True})
        enricher._cache_result("ip:B", {"b": True})
        enricher._cache_result("ip:C", {"c": True})

        # Access A to move it to the end
        enricher._is_cached("ip:A")

        # A should now be at the end (most recently used)
        keys = list(enricher._cache.keys())
        assert keys[-1] == "ip:A"
        assert keys[0] == "ip:B"


# =========================================================================
# 3. enrich_ip — skips private/invalid IPs
# =========================================================================


class TestEnrichIPSkipsPrivate:
    @pytest.mark.asyncio
    async def test_empty_ip_returns_empty(self):
        enricher = _make_enricher()
        result = await enricher.enrich_ip("")
        assert result == {}

    @pytest.mark.asyncio
    async def test_invalid_ip_returns_empty(self):
        enricher = _make_enricher()
        result = await enricher.enrich_ip("not-an-ip")
        assert result == {}

    @pytest.mark.asyncio
    async def test_private_ip_returns_empty(self):
        enricher = _make_enricher()
        result = await enricher.enrich_ip("10.0.0.1")
        assert result == {}

    @pytest.mark.asyncio
    async def test_loopback_returns_empty(self):
        enricher = _make_enricher()
        result = await enricher.enrich_ip("127.0.0.1")
        assert result == {}


# =========================================================================
# 4. enrich_ip — cache integration
# =========================================================================


class TestEnrichIPCacheIntegration:
    @pytest.mark.asyncio
    async def test_cached_result_returned_without_query(self):
        enricher = _make_enricher()
        cached = {"feeds": [], "threat_score": 42, "is_known_attacker": False}
        enricher._cache_result("ip:8.8.8.8", cached)

        result = await enricher.enrich_ip("8.8.8.8")
        assert result["threat_score"] == 42

    @pytest.mark.asyncio
    async def test_db_cache_promotes_to_memory(self):
        pool = MagicMock()
        conn = AsyncMock()
        pool.acquire.return_value.__aenter__ = AsyncMock(return_value=conn)
        pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

        db_result = {"feeds": [], "threat_score": 77, "is_known_attacker": True}
        conn.fetchrow.return_value = {"result": db_result, "expires_at": "2099-01-01"}

        enricher = _make_enricher(pool=pool)
        enricher._cache.clear()

        result = await enricher.enrich_ip("93.184.216.34")
        assert result["threat_score"] == 77
        # Should now be in memory cache
        assert enricher._is_cached("ip:93.184.216.34") is not None


# =========================================================================
# 5. Feed queries — GreyNoise
# =========================================================================


class TestGreyNoiseFeed:
    @pytest.mark.asyncio
    async def test_greynoise_malicious(self):
        enricher = _make_enricher(greynoise_key="test-key")
        mock_client = AsyncMock()
        mock_client.get.return_value = _mock_response(
            200,
            json_data={
                "classification": "malicious",
                "noise": True,
                "tags": ["scanner", "bruteforce"],
                "name": "Known Attacker",
            },
        )
        enricher._client = mock_client

        result = await enricher._query_greynoise("1.2.3.4")
        assert result["feed"] == "greynoise"
        assert result["classification"] == "malicious"
        assert result["noise"] is True
        assert "scanner" in result["tags"]

    @pytest.mark.asyncio
    async def test_greynoise_not_found(self):
        enricher = _make_enricher(greynoise_key="test-key")
        mock_client = AsyncMock()
        resp = _mock_response(404)
        resp.raise_for_status = MagicMock()  # 404 doesn't raise
        mock_client.get.return_value = resp
        enricher._client = mock_client

        result = await enricher._query_greynoise("1.2.3.4")
        assert result["classification"] == "unknown"
        assert result["noise"] is False

    @pytest.mark.asyncio
    async def test_greynoise_timeout(self):
        enricher = _make_enricher(greynoise_key="test-key")
        mock_client = AsyncMock()
        mock_client.get.side_effect = httpx.ReadTimeout("timed out")
        enricher._client = mock_client

        result = await enricher._query_greynoise("1.2.3.4")
        assert result is None


# =========================================================================
# 6. Feed queries — abuse.ch
# =========================================================================


class TestAbuseCHFeed:
    @pytest.mark.asyncio
    async def test_abusech_listed(self):
        enricher = _make_enricher(abusech=True)
        mock_client = AsyncMock()
        csv_body = "2024-01-15 08:12:34,1.2.3.4,443,Dridex\n"
        mock_client.post.return_value = _mock_response(200, text=csv_body)
        enricher._client = mock_client

        result = await enricher._query_abusech("1.2.3.4")
        assert result["feed"] == "abuse_ch"
        assert result["listed"] is True

    @pytest.mark.asyncio
    async def test_abusech_not_listed(self):
        enricher = _make_enricher(abusech=True)
        mock_client = AsyncMock()
        csv_body = "2024-01-15 08:12:34,5.6.7.8,443,Dridex\n"
        mock_client.post.return_value = _mock_response(200, text=csv_body)
        enricher._client = mock_client

        result = await enricher._query_abusech("1.2.3.4")
        assert result["feed"] == "abuse_ch"
        assert result["listed"] is False

    @pytest.mark.asyncio
    async def test_abusech_error_returns_none(self):
        enricher = _make_enricher(abusech=True)
        mock_client = AsyncMock()
        mock_client.post.side_effect = httpx.ConnectError("connection refused")
        enricher._client = mock_client

        result = await enricher._query_abusech("1.2.3.4")
        assert result is None


# =========================================================================
# 7. Feed queries — AlienVault OTX
# =========================================================================


class TestOTXFeed:
    @pytest.mark.asyncio
    async def test_otx_with_pulses(self):
        enricher = _make_enricher(otx_key="test-key")
        mock_client = AsyncMock()
        mock_client.get.return_value = _mock_response(
            200,
            json_data={
                "pulse_info": {
                    "count": 5,
                    "pulses": [
                        {"tags": ["malware", "c2"]},
                        {"tags": ["apt"]},
                    ],
                },
                "reputation": 3,
            },
        )
        enricher._client = mock_client

        result = await enricher._query_otx("1.2.3.4")
        assert result["feed"] == "otx"
        assert result["pulse_count"] == 5
        assert result["reputation"] == 3
        assert "malware" in result["tags"]
        assert "apt" in result["tags"]

    @pytest.mark.asyncio
    async def test_otx_timeout(self):
        enricher = _make_enricher(otx_key="test-key")
        mock_client = AsyncMock()
        mock_client.get.side_effect = httpx.ReadTimeout("timeout")
        enricher._client = mock_client

        result = await enricher._query_otx("1.2.3.4")
        assert result is None


# =========================================================================
# 8. Feed queries — Shodan
# =========================================================================


class TestShodanFeed:
    @pytest.mark.asyncio
    async def test_shodan_host_found(self):
        enricher = _make_enricher(shodan_key="test-key")
        mock_client = AsyncMock()
        mock_client.get.return_value = _mock_response(
            200,
            json_data={
                "ports": [22, 80, 443],
                "vulns": ["CVE-2021-44228", "CVE-2023-1234"],
                "tags": ["cloud"],
                "org": "Example Corp",
            },
        )
        enricher._client = mock_client

        result = await enricher._query_shodan("1.2.3.4")
        assert result["feed"] == "shodan"
        assert result["ports"] == [22, 80, 443]
        assert len(result["vulns"]) == 2
        assert result["org"] == "Example Corp"

    @pytest.mark.asyncio
    async def test_shodan_not_found(self):
        enricher = _make_enricher(shodan_key="test-key")
        mock_client = AsyncMock()
        resp = _mock_response(404)
        resp.raise_for_status = MagicMock()
        mock_client.get.return_value = resp
        enricher._client = mock_client

        result = await enricher._query_shodan("1.2.3.4")
        assert result["ports"] == []
        assert result["vulns"] == []

    @pytest.mark.asyncio
    async def test_shodan_error(self):
        enricher = _make_enricher(shodan_key="test-key")
        mock_client = AsyncMock()
        mock_client.get.side_effect = httpx.ConnectError("refused")
        enricher._client = mock_client

        result = await enricher._query_shodan("1.2.3.4")
        assert result is None


# =========================================================================
# 9. Threat score calculation
# =========================================================================


class TestThreatScoreCalculation:
    @pytest.mark.asyncio
    async def test_greynoise_malicious_scores_85(self):
        enricher = _make_enricher(greynoise_key="key")
        enricher._abusech_enabled = False
        mock_client = AsyncMock()
        mock_client.get.return_value = _mock_response(
            200,
            json_data={
                "classification": "malicious",
                "noise": True,
                "tags": [],
            },
        )
        enricher._client = mock_client

        result = await enricher.enrich_ip("93.184.216.34")
        assert result["threat_score"] == 85
        assert result["is_known_attacker"] is True

    @pytest.mark.asyncio
    async def test_greynoise_benign_scores_10(self):
        enricher = _make_enricher(greynoise_key="key")
        enricher._abusech_enabled = False
        mock_client = AsyncMock()
        mock_client.get.return_value = _mock_response(
            200,
            json_data={
                "classification": "benign",
                "noise": False,
                "tags": [],
            },
        )
        enricher._client = mock_client

        result = await enricher.enrich_ip("93.184.216.34")
        assert result["threat_score"] == 10
        assert result["is_known_attacker"] is False

    @pytest.mark.asyncio
    async def test_greynoise_noise_scores_50(self):
        enricher = _make_enricher(greynoise_key="key")
        enricher._abusech_enabled = False
        mock_client = AsyncMock()
        mock_client.get.return_value = _mock_response(
            200,
            json_data={
                "classification": "unknown",
                "noise": True,
                "tags": [],
            },
        )
        enricher._client = mock_client

        result = await enricher.enrich_ip("93.184.216.34")
        assert result["threat_score"] == 50

    @pytest.mark.asyncio
    async def test_abusech_listed_scores_90(self):
        enricher = _make_enricher(abusech=True)
        mock_client = AsyncMock()
        csv_body = ",1.2.3.4,"
        mock_client.post.return_value = _mock_response(200, text=csv_body)
        enricher._client = mock_client

        result = await enricher.enrich_ip("1.2.3.4")
        assert result["threat_score"] == 90
        assert result["is_known_attacker"] is True

    @pytest.mark.asyncio
    async def test_otx_high_pulse_count_scores_high(self):
        enricher = _make_enricher(otx_key="key")
        enricher._abusech_enabled = False
        mock_client = AsyncMock()
        mock_client.get.return_value = _mock_response(
            200,
            json_data={
                "pulse_info": {"count": 7, "pulses": []},
                "reputation": 5,
            },
        )
        enricher._client = mock_client

        result = await enricher.enrich_ip("93.184.216.34")
        # 7 pulses * 15 = 105 -> capped at 100
        assert result["threat_score"] == 100
        assert result["is_known_attacker"] is True

    @pytest.mark.asyncio
    async def test_shodan_vulns_add_to_score(self):
        enricher = _make_enricher(shodan_key="key")
        enricher._abusech_enabled = False
        mock_client = AsyncMock()
        mock_client.get.return_value = _mock_response(
            200,
            json_data={
                "ports": [22, 80],
                "vulns": ["CVE-2021-44228"],
                "tags": [],
                "org": "",
            },
        )
        enricher._client = mock_client

        result = await enricher.enrich_ip("93.184.216.34")
        # 2 ports * 10 + 1 vuln * 20 = 40
        assert result["threat_score"] == 40
        assert result["is_known_attacker"] is False

    @pytest.mark.asyncio
    async def test_no_feeds_enabled_scores_zero(self):
        enricher = _make_enricher()
        enricher._abusech_enabled = False

        result = await enricher.enrich_ip("93.184.216.34")
        assert result["threat_score"] == 0
        assert result["is_known_attacker"] is False
        assert result["feeds"] == []


# =========================================================================
# 10. Close
# =========================================================================


class TestClose:
    @pytest.mark.asyncio
    async def test_close_shuts_down_client(self):
        enricher = _make_enricher()
        mock_client = AsyncMock()
        enricher._client = mock_client
        await enricher.close()
        mock_client.aclose.assert_awaited_once()
        assert enricher._client is None

    @pytest.mark.asyncio
    async def test_ensure_client_raises_after_close(self):
        enricher = _make_enricher()
        await enricher.close()
        with pytest.raises(RuntimeError, match="has been closed"):
            enricher._ensure_client()
