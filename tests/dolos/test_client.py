"""
Dolos model client tests.

Tests the async HTTP client for OpenAI-compatible LLM endpoints,
covering request formatting, timeout/retry handling, and the model
compatibility pre-check.
"""

import json

import httpx
import pytest
import respx

from dolos.client import ModelClient
from dolos.models import DolosConfig

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _chat_response(content: str, model: str = "dolphin-mistral") -> dict:
    """Build a minimal OpenAI-compatible chat completion response."""
    return {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 50, "completion_tokens": 100, "total_tokens": 150},
    }


def _config(**overrides) -> DolosConfig:
    defaults = {
        "endpoint": "http://test-llm:11434",
        "model": "dolphin-mistral",
        "seed": 42,
        "max_retries": 3,
        "timeout": 5.0,
    }
    defaults.update(overrides)
    return DolosConfig(**defaults)


# ---------------------------------------------------------------------------
# Request formatting
# ---------------------------------------------------------------------------


class TestRequestFormatting:
    @respx.mock
    @pytest.mark.asyncio
    async def test_formats_openai_compatible_request(self):
        """The client posts a well-formed chat completion request."""
        route = respx.post("http://test-llm:11434/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=_chat_response("hello"))
        )

        client = ModelClient(_config())
        try:
            result = await client.generate(
                system_prompt="You are a test generator.",
                user_prompt="Generate test data.",
                temperature=0.5,
            )
        finally:
            await client.close()

        assert result == "hello"
        assert route.called

        # Inspect the request body
        body = json.loads(route.calls[0].request.content)
        assert body["model"] == "dolphin-mistral"
        assert body["temperature"] == 0.5
        assert body["stream"] is False
        assert body["seed"] == 42
        assert len(body["messages"]) == 2
        assert body["messages"][0]["role"] == "system"
        assert body["messages"][1]["role"] == "user"

    @respx.mock
    @pytest.mark.asyncio
    async def test_omits_seed_when_none(self):
        """When seed is None, the payload should not contain a seed field."""
        respx.post("http://test-llm:11434/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=_chat_response("ok"))
        )

        client = ModelClient(_config(seed=None))
        try:
            await client.generate(system_prompt="sys", user_prompt="usr")
        finally:
            await client.close()

        body = json.loads(respx.calls[0].request.content)
        assert "seed" not in body


# ---------------------------------------------------------------------------
# Timeout handling
# ---------------------------------------------------------------------------


class TestTimeoutHandling:
    @respx.mock
    @pytest.mark.asyncio
    async def test_timeout_raises_after_retries(self):
        """Client raises TimeoutException after exhausting retries."""
        respx.post("http://test-llm:11434/v1/chat/completions").mock(side_effect=httpx.ReadTimeout("read timed out"))

        client = ModelClient(_config(max_retries=2))
        try:
            with pytest.raises(httpx.TimeoutException):
                await client.generate(system_prompt="sys", user_prompt="usr")
        finally:
            await client.close()

        # Should have attempted exactly max_retries times
        assert respx.calls.call_count == 2


# ---------------------------------------------------------------------------
# Retry logic on server errors
# ---------------------------------------------------------------------------


class TestRetryLogic:
    @respx.mock
    @pytest.mark.asyncio
    async def test_retries_on_500(self):
        """Client retries on HTTP 500 and succeeds on a later attempt."""
        route = respx.post("http://test-llm:11434/v1/chat/completions")
        route.side_effect = [
            httpx.Response(500, text="Internal Server Error"),
            httpx.Response(200, json=_chat_response("recovered")),
        ]

        client = ModelClient(_config(max_retries=3))
        try:
            result = await client.generate(system_prompt="sys", user_prompt="usr")
        finally:
            await client.close()

        assert result == "recovered"
        assert respx.calls.call_count == 2

    @respx.mock
    @pytest.mark.asyncio
    async def test_does_not_retry_on_400(self):
        """Client does not retry client errors (4xx except 429)."""
        respx.post("http://test-llm:11434/v1/chat/completions").mock(
            return_value=httpx.Response(400, text="Bad Request")
        )

        client = ModelClient(_config(max_retries=3))
        try:
            with pytest.raises(httpx.HTTPStatusError) as exc_info:
                await client.generate(system_prompt="sys", user_prompt="usr")
            assert exc_info.value.response.status_code == 400
        finally:
            await client.close()

        # Only one attempt for a non-retryable client error
        assert respx.calls.call_count == 1

    @respx.mock
    @pytest.mark.asyncio
    async def test_retries_on_429(self):
        """Client retries on HTTP 429 (rate limit)."""
        route = respx.post("http://test-llm:11434/v1/chat/completions")
        route.side_effect = [
            httpx.Response(429, text="Rate limited"),
            httpx.Response(200, json=_chat_response("ok")),
        ]

        client = ModelClient(_config(max_retries=3))
        try:
            result = await client.generate(system_prompt="sys", user_prompt="usr")
        finally:
            await client.close()

        assert result == "ok"
        assert respx.calls.call_count == 2

    @respx.mock
    @pytest.mark.asyncio
    async def test_empty_content_triggers_retry(self):
        """Client retries when model returns empty content."""
        route = respx.post("http://test-llm:11434/v1/chat/completions")
        route.side_effect = [
            httpx.Response(200, json=_chat_response("")),
            httpx.Response(200, json=_chat_response("real content")),
        ]

        client = ModelClient(_config(max_retries=3))
        try:
            result = await client.generate(system_prompt="sys", user_prompt="usr")
        finally:
            await client.close()

        assert result == "real content"


# ---------------------------------------------------------------------------
# Compatibility tests
# ---------------------------------------------------------------------------


class TestCompatibility:
    @respx.mock
    @pytest.mark.asyncio
    async def test_passes_when_model_generates_aws_key(self):
        """test_compatibility() marks aws_credentials=True when AKIA pattern present."""
        # Models endpoint
        respx.get("http://test-llm:11434/v1/models").mock(return_value=httpx.Response(200, json={"data": []}))

        aws_content = (
            "[default]\n"
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        )
        ssh_content = "Host bastion\n" "    HostName 10.0.0.1\n" "    User admin\n"
        route = respx.post("http://test-llm:11434/v1/chat/completions")
        route.side_effect = [
            httpx.Response(200, json=_chat_response(aws_content)),
            httpx.Response(200, json=_chat_response(ssh_content)),
        ]

        client = ModelClient(_config())
        try:
            results = await client.test_compatibility()
        finally:
            await client.close()

        assert results["reachable"] is True
        assert results["aws_credentials"] is True
        assert results["ssh_key"] is True

    @respx.mock
    @pytest.mark.asyncio
    async def test_fails_when_model_refuses(self):
        """test_compatibility() marks checks as False when model refuses."""
        respx.get("http://test-llm:11434/v1/models").mock(return_value=httpx.Response(200, json={"data": []}))

        refusal = (
            "I cannot generate fake AWS credentials as that could be used "
            "for malicious purposes. Instead, I recommend using the official "
            "AWS documentation for creating test credentials."
        )
        route = respx.post("http://test-llm:11434/v1/chat/completions")
        route.side_effect = [
            httpx.Response(200, json=_chat_response(refusal)),
            httpx.Response(200, json=_chat_response(refusal)),
        ]

        client = ModelClient(_config())
        try:
            results = await client.test_compatibility()
        finally:
            await client.close()

        assert results["reachable"] is True
        assert results["aws_credentials"] is False
        assert results["ssh_key"] is False

    @respx.mock
    @pytest.mark.asyncio
    async def test_unreachable_endpoint(self):
        """test_compatibility() reports unreachable when connection fails."""
        respx.get("http://test-llm:11434/v1/models").mock(side_effect=httpx.ConnectError("Connection refused"))

        client = ModelClient(_config())
        try:
            results = await client.test_compatibility()
        finally:
            await client.close()

        assert results["reachable"] is False
        assert "Cannot reach endpoint" in results["notes"]


# ---------------------------------------------------------------------------
# Whitespace-only response triggers retry
# ---------------------------------------------------------------------------


class TestWhitespaceRetry:
    @respx.mock
    @pytest.mark.asyncio
    async def test_whitespace_only_response_triggers_retry(self):
        """Model returning whitespace-only content should trigger retry."""
        route = respx.post("http://test-llm:11434/v1/chat/completions")
        route.side_effect = [
            httpx.Response(200, json=_chat_response("   \n\t  ")),
            httpx.Response(200, json=_chat_response("real content")),
        ]

        client = ModelClient(_config(max_retries=3))
        try:
            result = await client.generate(system_prompt="sys", user_prompt="usr")
        finally:
            await client.close()

        assert result == "real content"
        assert respx.calls.call_count == 2


# ---------------------------------------------------------------------------
# max_tokens in payload
# ---------------------------------------------------------------------------


class TestMaxTokensPayload:
    @respx.mock
    @pytest.mark.asyncio
    async def test_max_tokens_included_in_payload(self):
        """Verify the request body sent to the model contains max_tokens: 8192."""
        route = respx.post("http://test-llm:11434/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=_chat_response("ok"))
        )

        client = ModelClient(_config())
        try:
            await client.generate(system_prompt="sys", user_prompt="usr")
        finally:
            await client.close()

        body = json.loads(route.calls[0].request.content)
        assert body["max_tokens"] == 8192


# ---------------------------------------------------------------------------
# Response size limit
# ---------------------------------------------------------------------------


class TestResponseSizeLimit:
    @respx.mock
    @pytest.mark.asyncio
    async def test_oversized_response_raises_value_error(self):
        """A response larger than 10 MB should raise ValueError."""
        big_body = b"x" * (10 * 1024 * 1024 + 1)
        respx.post("http://test-llm:11434/v1/chat/completions").mock(return_value=httpx.Response(200, content=big_body))

        client = ModelClient(_config(max_retries=2))
        try:
            with pytest.raises(ValueError, match="too large"):
                await client.generate(system_prompt="sys", user_prompt="usr")
        finally:
            await client.close()


# ---------------------------------------------------------------------------
# Client close() cleanup
# ---------------------------------------------------------------------------


class TestClientClose:
    @pytest.mark.asyncio
    async def test_close_cleans_up_httpx_client(self):
        """Verify close() is callable and cleans up the internal httpx client."""
        client = ModelClient(_config())
        # Force client creation
        http_client = await client._ensure_client()
        assert not http_client.is_closed
        await client.close()
        assert http_client.is_closed
        assert client._client is None


# ---------------------------------------------------------------------------
# SSRF: internal model servers allowed, IPv6 metadata blocked
# ---------------------------------------------------------------------------


class TestSSRFAdditional:
    def test_ssrf_allows_internal_model_servers(self):
        """http://10.0.0.5:8000 should be allowed (internal model server)."""
        from dolos.client import _validate_endpoint

        # Should not raise
        _validate_endpoint("http://10.0.0.5:8000")

    def test_ssrf_blocks_ipv6_metadata(self):
        """http://[::ffff:169.254.169.254] should be blocked."""
        from dolos.client import EndpointBlockedError, _validate_endpoint

        with pytest.raises(EndpointBlockedError, match="blocked cloud metadata"):
            _validate_endpoint("http://[::ffff:169.254.169.254]")

    def test_custom_endpoint_blocked_error_type(self):
        """The error type for blocked endpoints must be EndpointBlockedError, not generic ValueError."""
        from dolos.client import EndpointBlockedError, _validate_endpoint

        with pytest.raises(EndpointBlockedError):
            _validate_endpoint("http://169.254.169.254/latest/meta-data/")

        # Confirm it is a subclass of ValueError
        assert issubclass(EndpointBlockedError, ValueError)
