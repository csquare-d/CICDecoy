"""
CI/CDecoy — Alert Notification Forwarder

Sends alert notifications to external services (Slack, Teams, PagerDuty, Email)
when high-severity events are detected.

Configuration via environment variables:
    ALERT_WEBHOOK_URL      — Slack/Teams incoming webhook URL
    ALERT_WEBHOOK_TYPE     — "slack", "teams", or "pagerduty" (default: auto-detect)
    ALERT_MIN_SEVERITY     — Minimum severity to forward: info, low, medium, high, critical (default: high)
    ALERT_PAGERDUTY_KEY    — PagerDuty Events API v2 routing key (if using PagerDuty)
    ALERT_RATE_LIMIT       — Max alerts per minute (default: 10)
    ALERT_ROUTING_RULES    — JSON array of routing rules (default: empty = send to all)

    ALERT_GENERIC_WEBHOOK_URL  — Generic webhook URL: POSTs raw alert JSON (Content-Type: application/json)
    ALERT_EMAIL_ENABLED        — Enable email alerts (default: false)
    ALERT_EMAIL_SMTP_HOST      — SMTP server hostname (default: smtp.gmail.com)
    ALERT_EMAIL_SMTP_PORT      — SMTP server port (default: 587)
    ALERT_EMAIL_SMTP_USER      — SMTP authentication username
    ALERT_EMAIL_SMTP_PASSWORD  — SMTP authentication password
    ALERT_EMAIL_SMTP_TLS       — TLS mode: "starttls", "ssl", or "none" (default: starttls)
    ALERT_EMAIL_FROM           — Sender address
    ALERT_EMAIL_TO             — Recipient address(es), comma-separated
    ALERT_EMAIL_SUBJECT_PREFIX — Subject line prefix (default: [CICDecoy Alert])
"""

import asyncio
import fnmatch
import hashlib
import hmac as hmac_mod
import ipaddress
import json
import logging
import os
import smtplib
import socket
import ssl as ssl_mod
import time
from collections import deque
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("cicdecoy.alerting")


def _validate_webhook_url(url: str) -> str:
    """Validate a webhook URL to prevent SSRF attacks.

    Only HTTPS (and HTTP for localhost dev) are allowed.  Hostnames that
    resolve to private/loopback/link-local IPs are rejected to prevent
    the forwarder from being used to probe internal services.

    Returns the validated URL or raises ValueError.
    """
    if not url:
        return url

    parsed = urlparse(url)

    # Only allow http(s) schemes
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Webhook URL scheme must be http or https, got: {parsed.scheme!r}")

    hostname = parsed.hostname or ""

    # Block URLs without a hostname
    if not hostname:
        raise ValueError("Webhook URL must include a hostname")

    # Check if hostname is a raw IP address in a private/reserved range
    try:
        addr = ipaddress.ip_address(hostname)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            raise ValueError(f"Webhook URL must not target private/loopback/link-local addresses: {hostname}")
    except ValueError as exc:
        # Re-raise our own ValueErrors, skip if it's just "not an IP"
        if "must not target" in str(exc) or "scheme must be" in str(exc):
            raise
        # Check for obfuscated IP addresses (hex, octal, decimal encoding)
        # e.g., 0x7f000001 = 127.0.0.1, 2130706433 = 127.0.0.1
        _obfuscated = hostname.lower().strip()
        try:
            # Try parsing as integer (decimal IP like 2130706433)
            if _obfuscated.isdigit():
                int_ip = int(_obfuscated)
                if 0 <= int_ip <= 0xFFFFFFFF:
                    addr = ipaddress.ip_address(int_ip)
                    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                        raise ValueError(f"Webhook URL uses obfuscated private IP: {hostname} ({addr})")
            # Try parsing hex (0x7f000001)
            elif _obfuscated.startswith("0x"):
                int_ip = int(_obfuscated, 16)
                if 0 <= int_ip <= 0xFFFFFFFF:
                    addr = ipaddress.ip_address(int_ip)
                    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                        raise ValueError(f"Webhook URL uses obfuscated private IP: {hostname} ({addr})")
        except (ValueError, OverflowError) as exc2:
            if "obfuscated" in str(exc2):
                raise exc2 from None
        # hostname is a DNS name — allow known webhook services,
        # block obviously internal hostnames
        lower = hostname.lower()
        _INTERNAL_SUFFIXES = (
            ".internal",
            ".local",
            ".localhost",
            ".svc",
            ".svc.cluster.local",
            ".corp",
            ".lan",
        )
        if any(lower.endswith(s) for s in _INTERNAL_SUFFIXES):
            raise ValueError(f"Webhook URL hostname looks internal: {hostname}") from None

    # Block obfuscated IP formats (hex, decimal, abbreviated)
    # These bypass ipaddress.ip_address() but resolve to private IPs
    try:
        resolved = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        if resolved:
            for _family, _, _, _, addr in resolved:
                ip_str = addr[0]
                try:
                    addr_obj = ipaddress.ip_address(ip_str)
                    if addr_obj.is_private or addr_obj.is_loopback or addr_obj.is_link_local or addr_obj.is_reserved:
                        raise ValueError(f"Webhook URL resolves to private/loopback address: {hostname} -> {ip_str}")
                except ValueError as ve:
                    if "resolves to" in str(ve):
                        raise
    except socket.gaierror:
        pass  # DNS resolution failed — allow (will fail at request time)
    except ValueError as ve:
        if "resolves to" in str(ve):
            raise

    return url


SEVERITY_LEVELS = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Severity → Slack sidebar color
_SEVERITY_COLORS = {
    "info": "#36a64f",
    "low": "#2196F3",
    "medium": "#FF9800",
    "high": "#FF5722",
    "critical": "#FF0000",
}

# Severity → PagerDuty Events API v2 severity string
_PD_SEVERITY = {
    "info": "info",
    "low": "warning",
    "medium": "warning",
    "high": "error",
    "critical": "critical",
}

PAGERDUTY_EVENTS_URL = "https://events.pagerduty.com/v2/enqueue"


class AlertForwarder:
    """Forwards high-severity CI/CDecoy events to Slack, Teams, PagerDuty, or Email."""

    def __init__(
        self,
        webhook_url: str | None = None,
        webhook_type: str | None = None,
        min_severity: str = "high",
        pagerduty_key: str | None = None,
        rate_limit: int = 10,
    ):
        raw_url = webhook_url or os.environ.get("ALERT_WEBHOOK_URL", "")
        try:
            self.webhook_url = _validate_webhook_url(raw_url)
        except ValueError as e:
            logger.error("Invalid webhook URL: %s", e)
            self.webhook_url = ""
        self.pagerduty_key = pagerduty_key or os.environ.get("ALERT_PAGERDUTY_KEY", "")
        if rate_limit:
            self.rate_limit = rate_limit
        else:
            try:
                self.rate_limit = int(os.environ.get("ALERT_RATE_LIMIT", "10"))
            except (ValueError, TypeError):
                logger.warning("Invalid ALERT_RATE_LIMIT env var, using default 10")
                self.rate_limit = 10

        # Resolve webhook type
        raw_type = webhook_type or os.environ.get("ALERT_WEBHOOK_TYPE", "")
        self.webhook_type = raw_type.lower() if raw_type else self._detect_type()

        # Severity threshold
        sev = (min_severity or os.environ.get("ALERT_MIN_SEVERITY", "high")).lower()
        if sev not in SEVERITY_LEVELS:
            logger.warning(f"Unknown severity '{sev}', defaulting to 'high'")
            sev = "high"
        self.threshold = SEVERITY_LEVELS[sev]

        # Sliding-window rate limiter (timestamps of recent sends)
        self._send_times: deque[float] = deque()

        # Lazy httpx client
        self._client: httpx.AsyncClient | None = None

        # HMAC-SHA256 signing key for webhook requests
        self._signing_key: str = os.environ.get("ALERT_WEBHOOK_SIGNING_KEY", "")

        # ── Routing rules ────────────────────────────────────────────
        self.routing_rules: list[dict] = []
        raw_rules = os.environ.get("ALERT_ROUTING_RULES", "")
        if raw_rules:
            try:
                parsed_rules = json.loads(raw_rules)
                if not isinstance(parsed_rules, list):
                    logger.error("ALERT_ROUTING_RULES must be a JSON array, got %s", type(parsed_rules).__name__)
                else:
                    for rule in parsed_rules:
                        if isinstance(rule, dict) and "match" in rule and "destinations" in rule:
                            self.routing_rules.append(rule)
                        else:
                            logger.warning(
                                "Skipping invalid routing rule (missing 'match' or 'destinations'): %s", rule
                            )
                    if self.routing_rules:
                        logger.info("Loaded %d alert routing rules", len(self.routing_rules))
            except json.JSONDecodeError as exc:
                logger.error("Failed to parse ALERT_ROUTING_RULES: %s", exc)

        # ── Generic webhook ──────────────────────────────────────────
        raw_generic = os.environ.get("ALERT_GENERIC_WEBHOOK_URL", "")
        try:
            self.generic_webhook_url = _validate_webhook_url(raw_generic)
        except ValueError as e:
            logger.error("Invalid generic webhook URL: %s", e)
            self.generic_webhook_url = ""

        # ── Email configuration ──────────────────────────────────────
        self.email_enabled = os.environ.get("ALERT_EMAIL_ENABLED", "false").lower() in ("true", "1", "yes")
        self.email_smtp_host = os.environ.get("ALERT_EMAIL_SMTP_HOST", "smtp.gmail.com")
        try:
            self.email_smtp_port = int(os.environ.get("ALERT_EMAIL_SMTP_PORT", "587"))
        except (ValueError, TypeError):
            logger.warning("Invalid ALERT_EMAIL_SMTP_PORT, using default 587")
            self.email_smtp_port = 587
        self.email_smtp_user = os.environ.get("ALERT_EMAIL_SMTP_USER", "")
        self.email_smtp_password = os.environ.get("ALERT_EMAIL_SMTP_PASSWORD", "")
        self.email_smtp_tls = os.environ.get("ALERT_EMAIL_SMTP_TLS", "starttls").lower()
        if self.email_smtp_tls not in ("starttls", "ssl", "none"):
            logger.warning(
                "Invalid ALERT_EMAIL_SMTP_TLS '%s', defaulting to 'starttls'",
                self.email_smtp_tls,
            )
            self.email_smtp_tls = "starttls"
        self.email_from = os.environ.get("ALERT_EMAIL_FROM", "cicdecoy-alerts@example.com")
        self.email_to = [addr.strip() for addr in os.environ.get("ALERT_EMAIL_TO", "").split(",") if addr.strip()]
        self.email_subject_prefix = os.environ.get("ALERT_EMAIL_SUBJECT_PREFIX", "[CICDecoy Alert]")
        if self.email_enabled and not self.email_to:
            logger.warning("ALERT_EMAIL_ENABLED is true but ALERT_EMAIL_TO is empty; email alerts will be skipped")
            self.email_enabled = False

        if self.email_enabled:
            logger.info(
                "Email alerting enabled: host=%s port=%d tls=%s to=%s",
                self.email_smtp_host,
                self.email_smtp_port,
                self.email_smtp_tls,
                ",".join(self.email_to),
            )

        self.enabled = bool(self.webhook_url or self.pagerduty_key or self.email_enabled or self.generic_webhook_url)
        if self.enabled:
            logger.info(
                f"AlertForwarder enabled: type={self.webhook_type} threshold={sev} rate_limit={self.rate_limit}/min"
            )
        else:
            logger.info("AlertForwarder disabled (no webhook URL, PagerDuty key, or email configured)")

    # ── Type detection ───────────────────────────────────────────────

    def _detect_type(self) -> str:
        hostname = urlparse(self.webhook_url).hostname or ""
        if hostname == "hooks.slack.com" or hostname.endswith(".hooks.slack.com"):
            return "slack"
        if hostname.endswith(".office.com") or hostname.endswith(".webhook.office.com"):
            return "teams"
        if self.pagerduty_key:
            return "pagerduty"
        return "slack"  # sensible default

    # ── Rate limiting ────────────────────────────────────────────────

    def _rate_limited(self) -> bool:
        now = time.monotonic()
        # Purge entries older than 60 seconds
        while self._send_times and self._send_times[0] < now - 60:
            self._send_times.popleft()
        # Minimum 2 seconds between alerts to prevent bursts
        if self._send_times and (now - self._send_times[-1]) < 2.0:
            return True
        return len(self._send_times) >= self.rate_limit

    def _record_send(self) -> None:
        self._send_times.append(time.monotonic())

    # ── Routing rules ───────────────────────────────────────────────

    def _match_rules(self, event: dict[str, Any]) -> list[str] | None:
        """Evaluate routing rules against an event.

        Returns a list of destination names (e.g. ["slack", "pagerduty"])
        if any rule matches, or None if no rules are configured / no rules
        match (meaning: use default send-to-all behavior).

        Each rule has a "match" dict with field-value pairs.  All fields in
        a rule must match for the rule to fire (AND logic).  Across rules,
        the first matching rule wins.

        Supported match fields: severity, event_type, decoy_name.
        Values support glob patterns via fnmatch (e.g. "dmz-*",
        "honeytoken.*").
        """
        if not self.routing_rules:
            return None

        severity = str(event.get("severity") or "info").lower()
        event_type = str(event.get("event_type") or "unknown")
        decoy_name = str(event.get("decoy_name") or "unknown")

        event_fields = {
            "severity": severity,
            "event_type": event_type,
            "decoy_name": decoy_name,
        }

        for rule in self.routing_rules:
            match_spec = rule.get("match", {})
            if not match_spec:
                continue

            matched = True
            for field, pattern in match_spec.items():
                value = event_fields.get(field)
                if value is None:
                    matched = False
                    break
                if not fnmatch.fnmatch(value, pattern):
                    matched = False
                    break

            if matched:
                destinations = rule.get("destinations", [])
                logger.debug(
                    "Routing rule matched: %s -> %s",
                    match_spec,
                    destinations,
                )
                return destinations

        # No rules matched — fall back to default (all destinations)
        return None

    # ── Public API ───────────────────────────────────────────────────

    async def maybe_send(self, event: dict[str, Any]) -> bool:
        """Send an alert if the event meets the severity threshold.

        Returns True if an alert was dispatched, False otherwise.
        """
        if not self.enabled:
            return False

        severity = str(event.get("severity") or "info").lower()
        level = SEVERITY_LEVELS.get(severity, 0)
        if level < self.threshold:
            return False

        if self._rate_limited():
            logger.warning("Alert rate limit reached, dropping notification")
            return False

        # Determine which destinations to send to
        destinations = self._match_rules(event)

        return await self._dispatch(event, destinations=destinations)

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None

    # ── Dispatch ─────────────────────────────────────────────────────

    async def _dispatch(
        self,
        event: dict[str, Any],
        destinations: list[str] | None = None,
    ) -> bool:
        if self._client is None:
            # Block redirect-based SSRF (e.g., 302 → http://169.254.169.254/)
            self._client = httpx.AsyncClient(
                timeout=10.0,
                follow_redirects=False,
            )

        # When no routing rules matched (destinations is None), send to the
        # single configured destination (original behavior) plus email if enabled.
        if destinations is None:
            sent = False
            if self.webhook_url or self.pagerduty_key:
                if self.webhook_type == "pagerduty":
                    payload = self._format_pagerduty(event)
                    url = PAGERDUTY_EVENTS_URL
                elif self.webhook_type == "teams":
                    payload = self._format_teams(event)
                    url = self.webhook_url
                else:
                    payload = self._format_slack(event)
                    url = self.webhook_url

                sent = await self._post(url, payload)

            if self.generic_webhook_url:
                if await self._post_generic_webhook(event):
                    sent = True

            if self.email_enabled:
                if await self._send_email(event):
                    sent = True

            return sent

        # Route to specific destinations based on matched rule
        any_sent = False
        for dest in destinations:
            dest = dest.lower()
            if dest == "pagerduty" and self.pagerduty_key:
                payload = self._format_pagerduty(event)
                if await self._post(PAGERDUTY_EVENTS_URL, payload):
                    any_sent = True
            elif dest == "teams" and self.webhook_url:
                payload = self._format_teams(event)
                if await self._post(self.webhook_url, payload):
                    any_sent = True
            elif dest == "slack" and self.webhook_url:
                payload = self._format_slack(event)
                if await self._post(self.webhook_url, payload):
                    any_sent = True
            elif dest == "email" and self.email_enabled:
                if await self._send_email(event):
                    any_sent = True
            elif dest == "webhook" and self.generic_webhook_url:
                if await self._post_generic_webhook(event):
                    any_sent = True
            else:
                logger.warning("Routing destination '%s' not configured, skipping", dest)

        return any_sent

    def _sign_payload(self, body: bytes) -> str:
        """Compute HMAC-SHA256 signature in GitHub webhook format."""
        return "sha256=" + hmac_mod.new(self._signing_key.encode(), body, hashlib.sha256).hexdigest()

    async def _post(self, url: str, payload: dict) -> bool:
        """POST with retry on 429 / 5xx (max 2 retries, exponential backoff)."""
        # Build headers, optionally with HMAC signature.
        # When signing is enabled, we pre-serialize the body to ensure
        # the exact bytes used for the HMAC are the same bytes sent
        # over the wire (httpx's json= kwarg may serialize differently).
        headers: dict[str, str] = {}
        send_kwargs: dict = {}
        if self._signing_key:
            body_bytes = json.dumps(payload, separators=(",", ":")).encode()
            headers["X-Signature-256"] = self._sign_payload(body_bytes)
            headers["Content-Type"] = "application/json"
            send_kwargs["content"] = body_bytes
        else:
            send_kwargs["json"] = payload

        for attempt in range(3):
            try:
                resp = await self._client.post(url, headers=headers, **send_kwargs)  # type: ignore[union-attr]
                if resp.status_code < 300:
                    self._record_send()
                    logger.debug(f"Alert sent ({self.webhook_type}): {resp.status_code}")
                    return True
                if resp.status_code == 429 or resp.status_code >= 500:
                    wait = 2**attempt
                    logger.warning(
                        f"Alert webhook returned {resp.status_code}, retrying in {wait}s (attempt {attempt + 1}/3)"
                    )
                    await asyncio.sleep(wait)
                    continue
                # 4xx (not 429) — don't retry
                logger.error("Alert webhook failed: %d %s", resp.status_code, resp.reason_phrase)
                return False
            except httpx.HTTPError as exc:
                logger.error("Alert webhook request error: %s", type(exc).__name__)
                logger.debug("Webhook error detail", exc_info=True)
                if attempt < 2:
                    await asyncio.sleep(2**attempt)
                    continue
                return False
        return False

    # ── Generic webhook ─────────────────────────────────────────────

    async def _post_generic_webhook(self, event: dict[str, Any]) -> bool:
        """POST the full alert event as raw JSON to the generic webhook URL.

        Unlike the Slack/Teams formatters that reshape the payload for a
        specific chat platform, this sends the complete event dict so that
        downstream consumers can process it however they need.
        """
        if not self.generic_webhook_url:
            return False

        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=10.0,
                follow_redirects=False,
            )

        body_bytes = json.dumps(event, default=str).encode()
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._signing_key:
            headers["X-Signature-256"] = self._sign_payload(body_bytes)

        for attempt in range(3):
            try:
                resp = await self._client.post(
                    self.generic_webhook_url,
                    content=body_bytes,
                    headers=headers,
                )
                if resp.status_code < 300:
                    self._record_send()
                    logger.debug("Generic webhook alert sent: %d", resp.status_code)
                    return True
                if resp.status_code == 429 or resp.status_code >= 500:
                    wait = 2**attempt
                    logger.warning(
                        "Generic webhook returned %d, retrying in %ds (attempt %d/3)",
                        resp.status_code,
                        wait,
                        attempt + 1,
                    )
                    await asyncio.sleep(wait)
                    continue
                logger.error(
                    "Generic webhook failed: %d %s",
                    resp.status_code,
                    resp.reason_phrase,
                )
                return False
            except httpx.HTTPError as exc:
                logger.error("Generic webhook request error: %s", type(exc).__name__)
                if attempt < 2:
                    await asyncio.sleep(2**attempt)
                    continue
                return False
        return False

    # ── Formatters ───────────────────────────────────────────────────

    @staticmethod
    def _extract(event: dict) -> dict:
        """Pull common fields from an enriched event dict."""
        severity = str(event.get("severity") or "unknown")
        source_ip = event.get("source_ip", "n/a")
        decoy = event.get("decoy_name", "unknown")
        session_id = event.get("session_id", "")
        timestamp = event.get("timestamp", "")

        # MITRE technique — take first if present
        techniques = event.get("mitre_techniques", [])
        if techniques and isinstance(techniques[0], dict):
            tech = f"{techniques[0].get('technique_id', '')} {techniques[0].get('technique_name', '')}".strip()
        elif techniques:
            tech = str(techniques[0])
        else:
            tech = "n/a"

        # Best-effort command extraction
        data = event.get("data", {})
        if not isinstance(data, dict):
            data = {}
        command = (data.get("command", data.get("input", "")) or "")[:256]

        return {
            "severity": severity,
            "source_ip": source_ip,
            "decoy": decoy,
            "session_id": session_id,
            "timestamp": timestamp,
            "technique": tech,
            "command": command,
        }

    def _format_slack(self, event: dict) -> dict:
        f = self._extract(event)
        blocks: list[dict] = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": "\U0001f6a8 CI/CDecoy Alert"},
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Severity:* {f['severity']}"},
                    {"type": "mrkdwn", "text": f"*Source IP:* {f['source_ip']}"},
                    {"type": "mrkdwn", "text": f"*Decoy:* {f['decoy']}"},
                    {"type": "mrkdwn", "text": f"*Technique:* {f['technique']}"},
                ],
            },
        ]
        if f["command"]:
            blocks.append(
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"*Command:* `{f['command']}`"},
                }
            )
        blocks.append(
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"Session {f['session_id'][:12] if f['session_id'] else 'n/a'} | {f['timestamp']}",
                    },
                ],
            }
        )
        return {"blocks": blocks}

    def _format_teams(self, event: dict) -> dict:
        f = self._extract(event)
        color = _SEVERITY_COLORS.get(str(f["severity"]).lower(), "FF0000").lstrip("#")
        facts = [
            {"name": "Source IP", "value": f["source_ip"]},
            {"name": "Decoy", "value": f["decoy"]},
            {"name": "Technique", "value": f["technique"]},
        ]
        if f["command"]:
            facts.append({"name": "Command", "value": f["command"]})
        return {
            "@type": "MessageCard",
            "themeColor": color,
            "title": f"CI/CDecoy Alert \u2014 {f['severity']}",
            "sections": [{"facts": facts}],
        }

    def _format_pagerduty(self, event: dict) -> dict:
        f = self._extract(event)
        pd_sev = _PD_SEVERITY.get(str(f["severity"]).lower(), "error")
        return {
            "routing_key": self.pagerduty_key,
            "event_action": "trigger",
            "payload": {
                "summary": f"CI/CDecoy: {f['severity']} alert from {f['decoy']} ({f['technique']})",
                "severity": pd_sev,
                "source": f["decoy"],
                "component": "cicdecoy",
                "custom_details": {
                    "source_ip": f["source_ip"],
                    "session_id": f["session_id"],
                    "technique": f["technique"],
                    "command": f["command"],
                    "timestamp": f["timestamp"],
                },
            },
        }

    # ── Email ───────────────────────────────────────────────────────

    @staticmethod
    def _html_escape(s: str) -> str:
        """Escape HTML special characters to prevent injection."""
        return (
            s.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;")
        )

    def _format_email_html(self, event: dict) -> str:
        """Build an HTML email body from an enriched event dict."""
        f = self._extract(event)
        color = _SEVERITY_COLORS.get(str(f["severity"]).lower(), "#FF0000")
        event_type = self._html_escape(str(event.get("event_type") or "unknown"))

        # Escape all user-controlled fields to prevent HTML injection
        severity_display = self._html_escape(f["severity"])
        decoy_display = self._html_escape(f["decoy"])
        source_ip_display = self._html_escape(f["source_ip"])
        technique_display = self._html_escape(f["technique"])
        timestamp_display = self._html_escape(f["timestamp"] or "n/a")
        session_id_display = self._html_escape(f["session_id"] or "n/a")

        command_row = ""
        if f["command"]:
            cmd_escaped = self._html_escape(f["command"])
            command_row = (
                f'<tr><td style="padding:6px 12px;font-weight:bold;color:#555;">'
                f'Command</td><td style="padding:6px 12px;">'
                f'<code style="background:#f4f4f4;padding:2px 6px;border-radius:3px;">'
                f"{cmd_escaped}</code></td></tr>"
            )

        return f"""\
<html>
<body style="font-family:Arial,Helvetica,sans-serif;margin:0;padding:0;background:#f9f9f9;">
<div style="max-width:600px;margin:20px auto;background:#fff;border:1px solid #ddd;border-radius:6px;overflow:hidden;">
  <div style="background:{color};padding:16px 20px;">
    <h2 style="margin:0;color:#fff;font-size:18px;">CI/CDecoy Alert &mdash; {severity_display.upper()}</h2>
  </div>
  <div style="padding:20px;">
    <table style="width:100%;border-collapse:collapse;font-size:14px;">
      <tr><td style="padding:6px 12px;font-weight:bold;color:#555;">Event Type</td>
          <td style="padding:6px 12px;">{event_type}</td></tr>
      <tr style="background:#f9f9f9;"><td style="padding:6px 12px;font-weight:bold;color:#555;">Severity</td>
          <td style="padding:6px 12px;"><span style="color:{color};font-weight:bold;">{severity_display.upper()}</span></td></tr>
      <tr><td style="padding:6px 12px;font-weight:bold;color:#555;">Decoy</td>
          <td style="padding:6px 12px;">{decoy_display}</td></tr>
      <tr style="background:#f9f9f9;"><td style="padding:6px 12px;font-weight:bold;color:#555;">Source IP</td>
          <td style="padding:6px 12px;">{source_ip_display}</td></tr>
      <tr><td style="padding:6px 12px;font-weight:bold;color:#555;">MITRE Technique</td>
          <td style="padding:6px 12px;">{technique_display}</td></tr>
      <tr style="background:#f9f9f9;"><td style="padding:6px 12px;font-weight:bold;color:#555;">Timestamp</td>
          <td style="padding:6px 12px;">{timestamp_display}</td></tr>
      <tr><td style="padding:6px 12px;font-weight:bold;color:#555;">Session ID</td>
          <td style="padding:6px 12px;">{session_id_display}</td></tr>
      {command_row}
    </table>
  </div>
  <div style="padding:12px 20px;background:#f4f4f4;font-size:12px;color:#888;text-align:center;">
    Sent by CI/CDecoy Alert Forwarder
  </div>
</div>
</body>
</html>"""

    async def _send_email(self, event: dict) -> bool:
        """Send an alert email using stdlib smtplib via asyncio.to_thread.

        Returns True on success, False on failure (non-fatal).
        """
        if not self.email_enabled or not self.email_to:
            return False

        f = self._extract(event)
        subject = f"{self.email_subject_prefix} {f['severity'].upper()} - {f['decoy']} ({f['technique']})"

        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = self.email_from
        msg["To"] = ", ".join(self.email_to)

        html_body = self._format_email_html(event)
        msg.attach(MIMEText(html_body, "html"))

        def _smtp_send() -> None:
            """Blocking SMTP send — runs in a thread."""
            if self.email_smtp_tls == "ssl":
                ctx = ssl_mod.create_default_context()
                server = smtplib.SMTP_SSL(
                    self.email_smtp_host,
                    self.email_smtp_port,
                    context=ctx,
                    timeout=10,
                )
            else:
                server = smtplib.SMTP(
                    self.email_smtp_host,
                    self.email_smtp_port,
                    timeout=10,
                )
                if self.email_smtp_tls == "starttls":
                    ctx = ssl_mod.create_default_context()
                    server.starttls(context=ctx)

            try:
                if self.email_smtp_user and self.email_smtp_password:
                    server.login(self.email_smtp_user, self.email_smtp_password)
                server.sendmail(self.email_from, self.email_to, msg.as_string())
            finally:
                server.quit()

        try:
            await asyncio.to_thread(_smtp_send)
            self._record_send()
            logger.debug("Email alert sent to %s", ", ".join(self.email_to))
            return True
        except Exception as exc:
            logger.warning(
                "Failed to send email alert: %s: %s",
                type(exc).__name__,
                exc,
            )
            return False
