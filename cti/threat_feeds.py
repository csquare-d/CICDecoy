"""
CI/CDecoy — Threat Intelligence Feed Enrichment

Enriches events with threat intelligence from external feeds:
  - GreyNoise (IP reputation / noise classification)
  - abuse.ch (SSL Blacklist lookup)
  - AlienVault OTX (pulse/reputation data)
  - Shodan (open ports, vulnerabilities)

All lookups are best-effort — failures never block event processing.
Uses in-memory LRU cache with TTL to minimize API calls.

Follows the same lazy-init / best-effort pattern as GeoIP enrichment
in enrichment.py.
"""

import ipaddress
import json
import logging
import os
import time
from collections import OrderedDict

import httpx
from metrics import (
    THREAT_FEED_CACHE_HITS,
    THREAT_FEED_ERRORS,
    THREAT_FEED_LOOKUPS,
)

logger = logging.getLogger("cicdecoy.threat_feeds")

# ═══════════════════════════════════════════════════════
#  Configuration (from environment)
# ═══════════════════════════════════════════════════════

GREYNOISE_API_KEY = os.environ.get("GREYNOISE_API_KEY", "")
ABUSE_CH_ENABLED = os.environ.get("ABUSE_CH_ENABLED", "true").lower() in ("true", "1", "yes")
ALIENVAULT_OTX_API_KEY = os.environ.get("ALIENVAULT_OTX_API_KEY", "")
SHODAN_API_KEY = os.environ.get("SHODAN_API_KEY", "")
CACHE_TTL = int(os.environ.get("THREAT_FEED_CACHE_TTL", "86400"))
REQUEST_TIMEOUT = float(os.environ.get("THREAT_FEED_TIMEOUT", "5"))

_MAX_CACHE_ENTRIES = 10_000


def _is_private_ip(ip_str: str) -> bool:
    """Return True if the IP is private, reserved, loopback, or link-local."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_reserved or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


class ThreatFeedEnricher:
    """Enriches events with threat intelligence from external feeds.

    Supports: GreyNoise (IP reputation), abuse.ch (blocklists),
              AlienVault OTX (pulse/reputation), Shodan (ports/vulns).
    All lookups are best-effort — failures never block event processing.
    Uses in-memory LRU cache with TTL to minimize API calls.
    """

    def __init__(self, pool=None):
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(REQUEST_TIMEOUT),
            follow_redirects=True,
        )
        # LRU cache: key -> (result_dict, expires_at_monotonic)
        self._cache: OrderedDict[str, tuple[dict, float]] = OrderedDict()
        self._pool = pool  # optional asyncpg pool for DB-backed cache
        self._cache_ttl = CACHE_TTL
        self._greynoise_enabled = bool(GREYNOISE_API_KEY)
        self._abusech_enabled = ABUSE_CH_ENABLED
        self._otx_enabled = bool(ALIENVAULT_OTX_API_KEY)
        self._shodan_enabled = bool(SHODAN_API_KEY)

        feeds = []
        if self._greynoise_enabled:
            feeds.append("greynoise")
        if self._abusech_enabled:
            feeds.append("abuse_ch")
        if self._otx_enabled:
            feeds.append("otx")
        if self._shodan_enabled:
            feeds.append("shodan")
        logger.info(
            "ThreatFeedEnricher initialised — enabled feeds: %s, db_cache=%s",
            feeds or "(none)",
            "yes" if pool else "no",
        )

    async def close(self):
        """Close the underlying httpx client to release connections."""
        if self._client:
            await self._client.aclose()
            self._client = None

    # ───────────────────────────────────────────────────
    #  Cache
    # ───────────────────────────────────────────────────

    def _is_cached(self, key: str) -> dict | None:
        """Check in-memory cache. Returns cached result or None."""
        entry = self._cache.get(key)
        if entry is None:
            return None
        result, expires_at = entry
        if time.monotonic() > expires_at:
            # Expired — remove and return miss
            del self._cache[key]
            return None
        # Move to end (most recently used)
        self._cache.move_to_end(key)
        THREAT_FEED_CACHE_HITS.inc()
        return result

    def _cache_result(self, key: str, result: dict) -> None:
        """Store result in cache with TTL. Evict oldest if at capacity."""
        expires_at = time.monotonic() + self._cache_ttl
        self._cache[key] = (result, expires_at)
        self._cache.move_to_end(key)
        # Evict oldest entries if over capacity
        while len(self._cache) > _MAX_CACHE_ENTRIES:
            self._cache.popitem(last=False)

    # ───────────────────────────────────────────────────
    #  DB-backed cache (persistent across restarts)
    # ───────────────────────────────────────────────────

    async def _db_cache_lookup(self, indicator: str, indicator_type: str) -> dict | None:
        """Check DB cache for a non-expired result."""
        if not self._pool:
            return None
        try:
            async with self._pool.acquire() as conn:
                row = await conn.fetchrow(
                    """SELECT result, expires_at FROM threat_feed_cache
                       WHERE indicator = $1 AND indicator_type = $2
                       AND expires_at > NOW()
                       LIMIT 1""",
                    indicator,
                    indicator_type,
                )
                if row:
                    return json.loads(row["result"]) if isinstance(row["result"], str) else row["result"]
        except Exception as e:
            logger.debug("DB cache lookup failed: %s", e)
        return None

    async def _db_cache_store(self, indicator: str, indicator_type: str, result: dict):
        """Store feed results in DB cache."""
        if not self._pool or not result:
            return
        try:
            async with self._pool.acquire() as conn:
                await conn.execute(
                    """INSERT INTO threat_feed_cache (indicator, indicator_type, result, fetched_at, expires_at)
                       VALUES ($1, $2, $3, NOW(), NOW() + make_interval(secs => $4))
                       ON CONFLICT (indicator, indicator_type) DO UPDATE
                       SET result = $3, fetched_at = NOW(),
                           expires_at = NOW() + make_interval(secs => $4)""",
                    indicator,
                    indicator_type,
                    json.dumps(result),
                    float(self._cache_ttl),
                )
        except Exception as e:
            logger.debug("DB cache store failed: %s", e)

    # ───────────────────────────────────────────────────
    #  Feed queries
    # ───────────────────────────────────────────────────

    def _ensure_client(self) -> httpx.AsyncClient:
        """Return the HTTP client, raising if the enricher has been closed."""
        if self._client is None:
            raise RuntimeError("ThreatFeedEnricher has been closed")
        return self._client

    async def _query_greynoise(self, ip: str) -> dict | None:
        """Query GreyNoise Community API for IP reputation.

        Returns a feed entry dict or None on failure.
        """
        try:
            client = self._ensure_client()
            resp = await client.get(
                f"https://api.greynoise.io/v3/community/{ip}",
                headers={"key": GREYNOISE_API_KEY, "Accept": "application/json"},
            )
            if resp.status_code == 404:
                # IP not found in GreyNoise — not noise
                return {"feed": "greynoise", "classification": "unknown", "noise": False, "tags": []}
            resp.raise_for_status()
            data = resp.json()
            classification = data.get("classification", "unknown")
            return {
                "feed": "greynoise",
                "classification": classification,
                "noise": data.get("noise", False),
                "tags": data.get("tags", []) if isinstance(data.get("tags"), list) else [],
                "name": data.get("name", ""),
            }
        except Exception as e:
            logger.debug("GreyNoise lookup failed for %s: %s", ip, e)
            THREAT_FEED_ERRORS.labels(feed="greynoise").inc()
            return None

    async def _query_abusech(self, ip: str) -> dict | None:
        """Query abuse.ch SSL Blacklist for IP presence.

        Returns a feed entry dict or None on failure.
        """
        try:
            client = self._ensure_client()
            resp = await client.post(
                "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
                # abuse.ch SSLBL provides a CSV; we check if IP appears.
                # The API endpoint for single-IP lookup:
                data={"search": ip},
                headers={"Accept": "text/plain"},
            )
            resp.raise_for_status()
            body = resp.text
            # The SSLBL CSV contains lines like:
            # 2024-01-15 08:12:34,1.2.3.4,443,Dridex
            # Use a comma-delimited check to avoid partial IP matches
            # (e.g., "1.2.3.4" matching "91.2.3.41").
            listed = f",{ip}," in body or body.startswith(f"{ip},") or f"\n{ip}," in body
            return {
                "feed": "abuse_ch",
                "listed": listed,
                "source": "sslbl",
            }
        except Exception as e:
            logger.debug("abuse.ch lookup failed for %s: %s", ip, e)
            THREAT_FEED_ERRORS.labels(feed="abuse_ch").inc()
            return None

    async def _query_otx(self, ip: str) -> dict | None:
        """Query AlienVault OTX for IP pulse/reputation data.

        Returns a feed entry dict or None on failure.
        """
        try:
            client = self._ensure_client()
            headers: dict[str, str] = {"Accept": "application/json"}
            if ALIENVAULT_OTX_API_KEY:
                headers["X-OTX-API-KEY"] = ALIENVAULT_OTX_API_KEY
            resp = await client.get(
                f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()
            pulse_count = data.get("pulse_info", {}).get("count", 0)
            reputation = data.get("reputation", 0)
            # Collect tags from pulses
            tags: list[str] = []
            for pulse in data.get("pulse_info", {}).get("pulses", []):
                for tag in pulse.get("tags", []):
                    if tag and tag not in tags:
                        tags.append(tag)
            return {
                "feed": "otx",
                "pulse_count": pulse_count,
                "reputation": reputation,
                "tags": tags,
            }
        except Exception as e:
            logger.debug("AlienVault OTX lookup failed for %s: %s", ip, e)
            THREAT_FEED_ERRORS.labels(feed="otx").inc()
            return None

    async def _query_shodan(self, ip: str) -> dict | None:
        """Query Shodan for host information (ports, vulns, org).

        Returns a feed entry dict or None on failure.
        """
        try:
            client = self._ensure_client()
            resp = await client.get(
                f"https://api.shodan.io/shodan/host/{ip}",
                params={"key": SHODAN_API_KEY},
            )
            if resp.status_code == 404:
                # Host not found in Shodan
                return {"feed": "shodan", "ports": [], "vulns": [], "tags": [], "org": ""}
            resp.raise_for_status()
            data = resp.json()
            ports = data.get("ports", [])
            vulns = list(data.get("vulns", []))
            tags = data.get("tags", []) if isinstance(data.get("tags"), list) else []
            org = data.get("org", "")
            return {
                "feed": "shodan",
                "ports": ports,
                "vulns": vulns,
                "tags": tags,
                "org": org,
            }
        except Exception as e:
            logger.debug("Shodan lookup failed for %s: %s", ip, e)
            THREAT_FEED_ERRORS.labels(feed="shodan").inc()
            return None

    # ───────────────────────────────────────────────────
    #  Public API
    # ───────────────────────────────────────────────────

    async def enrich_ip(self, ip: str) -> dict:
        """Look up IP across all enabled feeds, return merged results.

        Returns:
            {
                "feeds": [{"feed": "greynoise", ...}, ...],
                "threat_score": 0-100,
                "is_known_attacker": bool,
            }
        Or empty dict for private/invalid IPs.
        """
        if not ip:
            return {}

        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return {}

        if _is_private_ip(ip):
            return {}

        THREAT_FEED_LOOKUPS.inc()

        # Check in-memory cache (fastest)
        cache_key = f"ip:{ip}"
        cached = self._is_cached(cache_key)
        if cached is not None:
            return cached

        # Check DB cache (survives restarts)
        db_cached = await self._db_cache_lookup(ip, "ip")
        if db_cached is not None:
            # Promote to in-memory cache and return
            # db_cached is the full result dict (feeds + threat_score + is_known_attacker)
            self._cache_result(cache_key, db_cached)
            THREAT_FEED_CACHE_HITS.inc()
            return db_cached

        feeds: list[dict] = []

        # Query enabled feeds — each wrapped in its own try/except
        if self._greynoise_enabled:
            gn_result = await self._query_greynoise(ip)
            if gn_result is not None:
                feeds.append(gn_result)

        if self._abusech_enabled:
            ac_result = await self._query_abusech(ip)
            if ac_result is not None:
                feeds.append(ac_result)

        if self._otx_enabled:
            otx_result = await self._query_otx(ip)
            if otx_result is not None:
                feeds.append(otx_result)

        if self._shodan_enabled:
            shodan_result = await self._query_shodan(ip)
            if shodan_result is not None:
                feeds.append(shodan_result)

        # Compute threat score (0-100, max across feeds)
        threat_score = 0
        is_known_attacker = False

        for feed in feeds:
            feed_name = feed.get("feed", "")
            if feed_name == "greynoise":
                classification = feed.get("classification", "unknown")
                if classification == "malicious":
                    threat_score = max(threat_score, 85)
                    is_known_attacker = True
                elif classification == "benign":
                    threat_score = max(threat_score, 10)
                elif feed.get("noise"):
                    threat_score = max(threat_score, 50)
            elif feed_name == "abuse_ch":
                if feed.get("listed"):
                    threat_score = max(threat_score, 90)
                    is_known_attacker = True
            elif feed_name == "otx":
                pulse_count = feed.get("pulse_count", 0)
                otx_score = min(pulse_count * 15, 100)
                threat_score = max(threat_score, otx_score)
                if otx_score >= 70:
                    is_known_attacker = True
            elif feed_name == "shodan":
                port_count = len(feed.get("ports", []))
                vuln_count = len(feed.get("vulns", []))
                shodan_score = min(port_count * 10 + vuln_count * 20, 100)
                threat_score = max(threat_score, shodan_score)

        result = {
            "feeds": feeds,
            "threat_score": threat_score,
            "is_known_attacker": is_known_attacker,
        }

        # Store in DB cache (persistent) — stores the full result dict
        await self._db_cache_store(ip, "ip", result)
        # Store in in-memory cache (fast)
        self._cache_result(cache_key, result)
        return result
