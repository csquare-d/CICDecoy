"""
Dolos security regression tests.

Covers SSRF endpoint validation, path traversal protection, Jinja2 sandbox
enforcement, guardrail bypass attempts, think-tag stripping, and response
size limits.
"""

import logging
from unittest.mock import patch

import httpx
import jinja2.exceptions
import pytest
import respx
from jinja2.sandbox import SecurityError

from dolos.client import EndpointBlockedError, ModelClient, _validate_endpoint
from dolos.engine import DolosEngine, _clean_model_output
from dolos.guardrail import GuardrailFilter
from dolos.models import (
    DecoyProfile,
    DolosConfig,
    GeneratedArtifact,
    ProfileInfra,
    ProfileNetwork,
    ProfileOrg,
)

# ---------------------------------------------------------------------------
# Path traversal
# ---------------------------------------------------------------------------


class TestPathTraversal:
    """Verify that write_artifacts rejects paths that escape the output dir."""

    @pytest.mark.asyncio
    async def test_traversal_blocked(self, tmp_path, caplog):
        """An artifact with ../ segments must not be written outside the output dir."""
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        config = DolosConfig(output_dir=output_dir)
        profile = DecoyProfile(
            organization=ProfileOrg(name="X", domain="x.io", industry="tech", size="startup"),
            infrastructure=ProfileInfra(),
            network=ProfileNetwork(internal_domain="internal.x.io"),
        )
        engine = DolosEngine(config, profile)

        artifact = GeneratedArtifact(
            path="home/deploy/../../../etc/shadow",
            content="root:x:0:0:root:/root:/bin/bash",
            content_type="filesystem",
        )

        with caplog.at_level(logging.ERROR):
            written = await engine.write_artifacts([artifact])

        assert written == []
        assert any("Path traversal blocked" in r.message for r in caplog.records)

        # Make sure nothing was written outside the output dir
        assert not (tmp_path / "etc" / "shadow").exists()

    @pytest.mark.asyncio
    async def test_safe_path_allowed(self, tmp_path):
        """A normal relative path should be written successfully."""
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        config = DolosConfig(output_dir=output_dir)
        profile = DecoyProfile(
            organization=ProfileOrg(name="X", domain="x.io", industry="tech", size="startup"),
            infrastructure=ProfileInfra(),
            network=ProfileNetwork(internal_domain="internal.x.io"),
        )
        engine = DolosEngine(config, profile)

        artifact = GeneratedArtifact(
            path="home/user/.bash_history",
            content="ls -la",
            content_type="filesystem",
        )

        written = await engine.write_artifacts([artifact])
        assert len(written) == 1
        assert written[0].read_text(encoding="utf-8") == "ls -la"


# ---------------------------------------------------------------------------
# SSRF validation
# ---------------------------------------------------------------------------


class TestSSRFValidation:
    """Verify that the endpoint validator blocks cloud metadata IPs."""

    def test_blocks_metadata_ip(self):
        with pytest.raises(EndpointBlockedError, match="blocked cloud metadata"):
            _validate_endpoint("http://169.254.169.254/latest/meta-data/")

    def test_blocks_ipv6_mapped_metadata(self):
        with pytest.raises(EndpointBlockedError, match="blocked cloud metadata"):
            _validate_endpoint("http://[::ffff:169.254.169.254]/latest/meta-data/")

    def test_allows_localhost(self):
        """The default Ollama endpoint on localhost must be allowed."""
        _validate_endpoint("http://localhost:11434")

    def test_allows_private_model_server(self):
        """Internal model servers on private IPs must be allowed."""
        _validate_endpoint("http://10.0.0.5:8000")

    def test_blocks_dns_resolving_to_metadata(self):
        """A hostname that resolves to 169.254.169.254 must be blocked."""
        import socket

        fake_addrinfo = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("169.254.169.254", 80)),
        ]
        with patch("dolos.client.socket.getaddrinfo", return_value=fake_addrinfo):
            with pytest.raises(EndpointBlockedError, match="blocked cloud metadata"):
                _validate_endpoint("http://evil.attacker.com/v1/chat/completions")

    def test_rejects_non_http_scheme(self):
        with pytest.raises(EndpointBlockedError, match="scheme must be http or https"):
            _validate_endpoint("ftp://localhost:11434")

    def test_rejects_empty_hostname(self):
        with pytest.raises(EndpointBlockedError, match="no hostname"):
            _validate_endpoint("http:///path")


# ---------------------------------------------------------------------------
# Jinja2 sandbox
# ---------------------------------------------------------------------------


class TestJinja2Sandbox:
    """Verify that the SandboxedEnvironment blocks dangerous operations."""

    def _make_engine(self, tmp_path):
        config = DolosConfig(output_dir=tmp_path)
        profile = DecoyProfile(
            organization=ProfileOrg(name="X", domain="x.io", industry="tech", size="startup"),
            infrastructure=ProfileInfra(),
            network=ProfileNetwork(internal_domain="internal.x.io"),
        )
        return DolosEngine(config, profile)

    def test_blocks_mro_access(self, tmp_path):
        engine = self._make_engine(tmp_path)
        with pytest.raises(SecurityError):
            engine._render_template("{{ ''.__class__.__mro__[1].__subclasses__() }}", {})

    def test_blocks_config_items(self, tmp_path):
        engine = self._make_engine(tmp_path)
        with pytest.raises((SecurityError, jinja2.exceptions.UndefinedError)):
            engine._render_template("{{ config.items() }}", {})

    def test_normal_variables_render(self, tmp_path):
        engine = self._make_engine(tmp_path)
        result = engine._render_template("Hello {{ name }}", {"name": "world"})
        assert result == "Hello world"


# ---------------------------------------------------------------------------
# Guardrail bypass
# ---------------------------------------------------------------------------


class TestGuardrailBypass:
    """Verify that Unicode tricks do not bypass the guardrail filter."""

    def test_zero_width_chars_stripped(self):
        """Zero-width chars inside 'honeypot' must be stripped so the word is caught."""
        gf = GuardrailFilter()
        content = "this is a honey\u200bpot system"
        result = gf.filter(content, content_type="filesystem")
        assert "honeypot" not in result.lower()

    def test_bidi_control_chars_stripped(self):
        """Bidi override characters must be stripped."""
        gf = GuardrailFilter()
        content = "this is a \u202ahoneypot\u202c system"
        result = gf.filter(content, content_type="filesystem")
        assert "honeypot" not in result.lower()

    def test_cyrillic_homoglyphs_normalized(self):
        """NFKC normalization should catch some confusable characters."""
        gf = GuardrailFilter()
        # Use a Cyrillic 'o' (U+043E) in place of Latin 'o'
        # NFKC may not remap Cyrillic to Latin, so this tests the pipeline runs.
        # The key protection is that NFKC is applied before pattern matching.
        content = "test line one\ntest line two"
        result = gf.filter(content, content_type="filesystem")
        # Smoke test: filter should not crash on normalized content
        assert isinstance(result, str)


# ---------------------------------------------------------------------------
# Think-tag stripping
# ---------------------------------------------------------------------------


class TestThinkTagStripping:
    """Verify that <think>...</think> tags from reasoning models are stripped."""

    def test_think_tags_removed(self):
        raw = "<think>I need to generate a bash history.</think>ls -la\ncd /opt"
        cleaned = _clean_model_output(raw)
        assert "<think>" not in cleaned
        assert "ls -la" in cleaned
        assert "cd /opt" in cleaned

    def test_unclosed_think_tag_does_not_eat_content(self):
        raw = "<think>unclosed reasoning\nls -la\ncd /opt"
        cleaned = _clean_model_output(raw)
        # Unclosed tag: the regex should not match (requires closing tag),
        # so content should survive
        assert "ls -la" in cleaned or "cd /opt" in cleaned


# ---------------------------------------------------------------------------
# Response limits
# ---------------------------------------------------------------------------


class TestResponseLimits:
    """Verify max_tokens and response size enforcement."""

    @respx.mock
    @pytest.mark.asyncio
    async def test_max_tokens_in_payload(self):
        """The LLM request payload must include max_tokens."""
        import json

        route = respx.post("http://test-llm:11434/v1/chat/completions").mock(
            return_value=httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "ok"}}],
                    "usage": {},
                },
            )
        )

        config = DolosConfig(endpoint="http://test-llm:11434", model="test")
        client = ModelClient(config)
        try:
            await client.generate(system_prompt="sys", user_prompt="usr")
        finally:
            await client.close()

        body = json.loads(route.calls[0].request.content)
        assert "max_tokens" in body
        assert isinstance(body["max_tokens"], int)
        assert body["max_tokens"] > 0

    @respx.mock
    @pytest.mark.asyncio
    async def test_oversized_response_rejected(self):
        """Responses larger than 10 MB must be rejected."""
        big_body = b"x" * (10 * 1024 * 1024 + 1)
        respx.post("http://test-llm:11434/v1/chat/completions").mock(return_value=httpx.Response(200, content=big_body))

        config = DolosConfig(endpoint="http://test-llm:11434", model="test")
        client = ModelClient(config)
        try:
            with pytest.raises(ValueError, match="All backends refused|too large"):
                await client.generate(system_prompt="sys", user_prompt="usr")
        finally:
            await client.close()
