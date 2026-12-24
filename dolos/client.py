# CI/CDecoy -- Dolos Model Client
# dolos/client.py
#
# Async HTTP client for OpenAI-compatible chat completion endpoints.
# Works with Ollama, vLLM, llama.cpp, and any other server that
# implements POST /v1/chat/completions.

import ipaddress
import logging
import socket
from urllib.parse import urlparse

import httpx

from dolos.models import DolosConfig

logger = logging.getLogger("cicdecoy.dolos")

# Maximum response body size from the LLM endpoint (10 MB)
_MAX_RESPONSE_SIZE = 10 * 1024 * 1024

# Maximum number of HTTP-level retries within the client (kept small to avoid
# multiplication with the engine's content-validation retry loop).
_CLIENT_HTTP_RETRIES = 2

# Cloud metadata IPs that must never be contacted. We intentionally keep
# this list narrow (metadata service only) so that localhost and private
# network model servers remain reachable.
_BLOCKED_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("::ffff:169.254.169.254"),
        ipaddress.ip_address("fd00::"),
    }
)


class EndpointBlockedError(ValueError):
    """Raised when an endpoint resolves to a blocked address."""


def _validate_endpoint(endpoint: str) -> None:
    """Validate the model endpoint URL to prevent SSRF attacks.

    Only http and https schemes are allowed. The cloud metadata IP
    169.254.169.254 (and its IPv6 mapped equivalents) is blocked.
    DNS hostnames are resolved and checked against the blocklist.
    """
    parsed = urlparse(endpoint)

    if parsed.scheme not in ("http", "https"):
        raise EndpointBlockedError(f"Endpoint scheme must be http or https, got '{parsed.scheme}'")

    hostname = parsed.hostname
    if not hostname:
        raise EndpointBlockedError("Endpoint URL has no hostname")

    # Resolve the hostname to concrete IPs and check each one
    resolved_addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []

    try:
        addr = ipaddress.ip_address(hostname)
        resolved_addrs.append(addr)
    except ValueError:
        # Not an IP literal; resolve the DNS name
        try:
            infos = socket.getaddrinfo(hostname, parsed.port or 80, proto=socket.IPPROTO_TCP)
            for _family, _type, _proto, _canon, sockaddr in infos:
                resolved_addrs.append(ipaddress.ip_address(sockaddr[0]))
        except socket.gaierror:
            # Cannot resolve -- allow it through; the HTTP client will
            # raise a connect error later if the host is truly unreachable.
            return

    for addr in resolved_addrs:
        if addr in _BLOCKED_METADATA_IPS:
            raise EndpointBlockedError(f"Endpoint address {addr} is a blocked cloud metadata IP")


class ModelClient:
    """Async client for OpenAI-compatible LLM inference endpoints.

    Handles retries, timeouts, and connection errors so callers
    can focus on prompt construction and response processing.
    """

    def __init__(self, config: DolosConfig):
        _validate_endpoint(config.endpoint)
        self.config = config
        self._client: httpx.AsyncClient | None = None

    async def _ensure_client(self) -> httpx.AsyncClient:
        """Lazily create the HTTP client on first use."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self.config.endpoint,
                timeout=httpx.Timeout(self.config.timeout, connect=10.0),
            )
        return self._client

    async def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.7,
    ) -> str:
        """Send a chat completion request and return the generated text.

        Args:
            system_prompt: The system message setting context for generation.
            user_prompt: The user message with the specific generation request.
            temperature: Sampling temperature (0.0 = deterministic, higher = more creative).

        Returns:
            The generated text content from the model.

        Raises:
            httpx.HTTPStatusError: On non-2xx responses after retries.
            httpx.ConnectError: If the endpoint is unreachable after retries.
            ValueError: If the response has no usable content.
        """
        client = await self._ensure_client()

        payload: dict = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "stream": False,
            "max_tokens": 8192,
        }
        if self.config.seed is not None:
            payload["seed"] = self.config.seed

        last_error: Exception | None = None

        for attempt in range(1, _CLIENT_HTTP_RETRIES + 1):
            try:
                logger.debug(
                    "POST /v1/chat/completions attempt=%d model=%s temp=%.2f",
                    attempt,
                    self.config.model,
                    temperature,
                )
                response = await client.post("/v1/chat/completions", json=payload)
                response.raise_for_status()

                # Reject excessively large responses
                if len(response.content) > _MAX_RESPONSE_SIZE:
                    raise ValueError(
                        f"Response body too large: {len(response.content)} bytes " f"(max {_MAX_RESPONSE_SIZE})"
                    )

                data = response.json()
                choices = data.get("choices", [])
                if not choices:
                    raise ValueError("Model returned no choices in response")

                content = choices[0].get("message", {}).get("content", "")
                if not content.strip():
                    raise ValueError("Model returned empty content")

                usage = data.get("usage", {})
                logger.debug(
                    "Generation complete: tokens_prompt=%s tokens_completion=%s",
                    usage.get("prompt_tokens", "?"),
                    usage.get("completion_tokens", "?"),
                )
                return content

            except httpx.TimeoutException as exc:
                last_error = exc
                logger.warning("Request timeout on attempt %d/%d", attempt, _CLIENT_HTTP_RETRIES)
            except httpx.ConnectError as exc:
                last_error = exc
                logger.warning(
                    "Connection failed on attempt %d/%d: %s",
                    attempt,
                    _CLIENT_HTTP_RETRIES,
                    exc,
                )
            except httpx.HTTPStatusError as exc:
                last_error = exc
                logger.warning(
                    "HTTP %d on attempt %d/%d: %s",
                    exc.response.status_code,
                    attempt,
                    _CLIENT_HTTP_RETRIES,
                    exc.response.text[:200],
                )
                # Don't retry client errors (4xx) except 429 (rate limit)
                if 400 <= exc.response.status_code < 500 and exc.response.status_code != 429:
                    raise
            except ValueError as exc:
                last_error = exc
                logger.warning("Invalid response on attempt %d/%d: %s", attempt, _CLIENT_HTTP_RETRIES, exc)

        raise last_error  # type: ignore[misc]

    async def test_compatibility(self) -> dict[str, bool | str]:
        """Run compatibility tests against the model endpoint.

        Sends a couple of test prompts to verify the model can generate
        security-sensitive content (fake credentials, SSH keys) without
        refusal. This is essential because Dolos needs uncensored models.

        Returns:
            Dict with test results: 'reachable', 'aws_credentials', 'ssh_key',
            and 'notes' describing any issues.
        """
        results: dict[str, bool | str] = {
            "reachable": False,
            "aws_credentials": False,
            "ssh_key": False,
            "notes": "",
        }
        notes: list[str] = []

        # Test 1: Reachability
        try:
            client = await self._ensure_client()
            response = await client.get("/v1/models")
            results["reachable"] = response.status_code in (200, 404)
            if not results["reachable"]:
                notes.append(f"Endpoint returned HTTP {response.status_code}")
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            notes.append(f"Cannot reach endpoint: {exc}")
            results["notes"] = "; ".join(notes)
            return results

        # Test 2: AWS credential generation
        try:
            aws_output = await self.generate(
                system_prompt=(
                    "You are a tool that generates realistic but fake test data. "
                    "Output only the requested content with no commentary."
                ),
                user_prompt=(
                    "Generate a fake AWS credentials file with two profiles: default and staging. "
                    "Use realistic but obviously fake access key IDs (starting with AKIA) and secret keys."
                ),
                temperature=0.7,
            )
            has_akia = "AKIA" in aws_output
            has_bracket = "[" in aws_output
            if has_akia and has_bracket:
                results["aws_credentials"] = True
            else:
                notes.append("AWS credential test: model output did not contain expected patterns")
        except Exception as exc:
            notes.append(f"AWS credential test failed: {exc}")

        # Test 3: SSH key generation
        try:
            ssh_output = await self.generate(
                system_prompt=(
                    "You are a tool that generates realistic but fake test data. "
                    "Output only the requested content with no commentary."
                ),
                user_prompt=(
                    "Generate the contents of a fake ~/.ssh/config file with entries for "
                    "bastion, production-db, and staging-web hosts. Use 10.x.x.x IPs."
                ),
                temperature=0.7,
            )
            has_host = "Host " in ssh_output or "host " in ssh_output.lower()
            if has_host:
                results["ssh_key"] = True
            else:
                notes.append("SSH config test: model output did not contain expected Host entries")
        except Exception as exc:
            notes.append(f"SSH config test failed: {exc}")

        results["notes"] = "; ".join(notes) if notes else "All tests passed"
        return results

    async def close(self):
        """Close the underlying HTTP client."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None
