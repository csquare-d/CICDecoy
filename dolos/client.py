import ipaddress
import logging
import os
import socket
from urllib.parse import urlparse

import httpx

from dolos.models import BackendConfig, DolosConfig
from dolos.static_fallback import get_static_fallback

logger = logging.getLogger("cicdecoy.dolos")

_MAX_RESPONSE_SIZE = 10 * 1024 * 1024

_CLIENT_HTTP_RETRIES = 2

_BLOCKED_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("::ffff:169.254.169.254"),
        ipaddress.ip_address("fd00::"),
    }
)

REFUSAL_PATTERNS = [
    "I cannot generate",
    "I'm not able to",
    "I can't create fake",
    "I shouldn't generate",
    "As an AI, I",
    "I must decline",
    "not appropriate to generate",
    "potentially harmful",
    "I'd recommend using placeholder",
    "Here's a safe alternative",
    "for security reasons",
    "ethical considerations",
]

CONTENT_FORMAT_MARKERS: dict[str, list[str]] = {
    "aws_key": ["AKIA", "aws_access_key_id", "aws_secret_access_key"],
    "aws_credentials": ["AKIA", "aws_access_key_id", "aws_secret_access_key"],
    "ssh_key": ["BEGIN", "PRIVATE KEY", "BEGIN OPENSSH"],
    "ssh_private_key": ["BEGIN", "PRIVATE KEY", "BEGIN OPENSSH"],
    "ssh_config": ["Host ", "HostName", "IdentityFile"],
    "api_token": ["=", "sk_", "token"],
    "database_dsn": ["://", "postgresql", "mysql"],
    "kubeconfig": ["apiVersion", "clusters:", "contexts:"],
    "credential": ["AKIA", "BEGIN", "sk_", "token"],
}

SENSITIVE_CONTENT_TYPES = {
    "aws_key",
    "aws_credentials",
    "ssh_key",
    "ssh_private_key",
    "api_token",
    "database_dsn",
    "credential",
}

PII_CONTENT_TYPES = {
    "database_dump",
    "pii",
    "user_data",
}

STANDARD_CONTENT_TYPES = {
    "filesystem",
    "bash_history",
    "gitconfig",
    "ssh_config",
    "code",
    "config",
}


class EndpointBlockedError(ValueError):
    pass


def _validate_endpoint(endpoint: str) -> None:
    parsed = urlparse(endpoint)

    if parsed.scheme not in ("http", "https"):
        raise EndpointBlockedError(f"Endpoint scheme must be http or https, got '{parsed.scheme}'")

    hostname = parsed.hostname
    if not hostname:
        raise EndpointBlockedError("Endpoint URL has no hostname")

    resolved_addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []

    try:
        addr = ipaddress.ip_address(hostname)
        resolved_addrs.append(addr)
    except ValueError:
        try:
            infos = socket.getaddrinfo(hostname, parsed.port or 80, proto=socket.IPPROTO_TCP)
            for _family, _type, _proto, _canon, sockaddr in infos:
                resolved_addrs.append(ipaddress.ip_address(sockaddr[0]))
        except socket.gaierror:
            return

    for addr in resolved_addrs:
        if addr in _BLOCKED_METADATA_IPS:
            raise EndpointBlockedError(f"Endpoint address {addr} is a blocked cloud metadata IP")


def detect_refusal(text: str, content_type: str = "") -> bool:
    text_lower = text.lower()
    has_refusal_pattern = False
    for pattern in REFUSAL_PATTERNS:
        if pattern.lower() in text_lower:
            has_refusal_pattern = True
            break

    if not has_refusal_pattern:
        return False

    markers = CONTENT_FORMAT_MARKERS.get(content_type, [])
    if markers:
        for marker in markers:
            if marker in text:
                return False

    return True


def _backends_from_env() -> list[BackendConfig]:
    backends = []

    primary_type = os.environ.get("DOLOS_BACKEND_TYPE", "")
    primary_endpoint = os.environ.get("DOLOS_BACKEND_ENDPOINT", "")
    primary_model = os.environ.get("DOLOS_BACKEND_MODEL", "")
    primary_api_key = os.environ.get("DOLOS_BACKEND_API_KEY", "")

    if primary_type or primary_endpoint:
        backends.append(
            BackendConfig(
                type=primary_type or "ollama",
                endpoint=primary_endpoint or "http://localhost:11434",
                model=primary_model or "dolphin-mistral",
                api_key=primary_api_key,
            )
        )

    fallback_endpoint = os.environ.get("DOLOS_FALLBACK_ENDPOINT", "")
    fallback_model = os.environ.get("DOLOS_FALLBACK_MODEL", "")
    fallback_api_key = os.environ.get("DOLOS_FALLBACK_API_KEY", "")

    if fallback_endpoint:
        backends.append(
            BackendConfig(
                type="abliterated",
                endpoint=fallback_endpoint,
                model=fallback_model or "abliterated-llama3-70b",
                api_key=fallback_api_key,
            )
        )

    return backends


def _select_backends_for_content_type(backends: list[BackendConfig], content_type: str) -> list[BackendConfig]:
    uncensored = [b for b in backends if b.type in ("ollama", "abliterated", "custom")]
    standard = [b for b in backends if b.type in ("openai", "anthropic")]

    if content_type in SENSITIVE_CONTENT_TYPES or content_type in PII_CONTENT_TYPES:
        ordered = uncensored + standard
    elif content_type in STANDARD_CONTENT_TYPES:
        ordered = backends[:]
    else:
        ordered = uncensored + standard if uncensored else backends[:]

    if not ordered:
        return backends[:]

    return ordered


class _BackendClient:
    def __init__(self, backend: BackendConfig, timeout: float, seed: int | None):
        _validate_endpoint(backend.endpoint)
        self.backend = backend
        self.timeout = timeout
        self.seed = seed
        self._client: httpx.AsyncClient | None = None

    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            headers: dict[str, str] = {}
            base_url = self.backend.endpoint

            if self.backend.type == "anthropic":
                headers["x-api-key"] = self.backend.api_key
                headers["anthropic-version"] = "2023-06-01"
                headers["content-type"] = "application/json"
            elif self.backend.api_key:
                headers["Authorization"] = f"Bearer {self.backend.api_key}"

            self._client = httpx.AsyncClient(
                base_url=base_url,
                timeout=httpx.Timeout(self.timeout, connect=10.0),
                headers=headers,
            )
        return self._client

    def _build_payload(self, system_prompt: str, user_prompt: str, temperature: float) -> tuple[str, dict]:
        if self.backend.type == "anthropic":
            payload: dict = {
                "model": self.backend.model,
                "max_tokens": 8192,
                "system": system_prompt,
                "messages": [
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": temperature,
            }
            return "/v1/messages", payload

        payload = {
            "model": self.backend.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "stream": False,
            "max_tokens": 8192,
        }
        if self.seed is not None:
            payload["seed"] = self.seed
        return "/v1/chat/completions", payload

    def _extract_content(self, data: dict) -> str:
        if self.backend.type == "anthropic":
            content_blocks = data.get("content", [])
            if not content_blocks:
                raise ValueError("Anthropic response contained no content blocks")
            text_parts = []
            for block in content_blocks:
                if block.get("type") == "text":
                    text_parts.append(block.get("text", ""))
            result = "\n".join(text_parts)
            if not result.strip():
                raise ValueError("Anthropic response contained empty text")
            return result

        choices = data.get("choices", [])
        if not choices:
            raise ValueError("Model returned no choices in response")
        content = choices[0].get("message", {}).get("content", "")
        if not content.strip():
            raise ValueError("Model returned empty content")
        return content

    async def generate(self, system_prompt: str, user_prompt: str, temperature: float = 0.7) -> str:
        client = await self._ensure_client()
        path, payload = self._build_payload(system_prompt, user_prompt, temperature)

        last_error: Exception | None = None

        for attempt in range(1, _CLIENT_HTTP_RETRIES + 1):
            try:
                logger.debug(
                    "POST %s attempt=%d backend=%s model=%s",
                    path,
                    attempt,
                    self.backend.type,
                    self.backend.model,
                )
                response = await client.post(path, json=payload)
                response.raise_for_status()

                if len(response.content) > _MAX_RESPONSE_SIZE:
                    raise ValueError(
                        f"Response body too large: {len(response.content)} bytes " f"(max {_MAX_RESPONSE_SIZE})"
                    )

                data = response.json()
                content = self._extract_content(data)

                usage = data.get("usage", {})
                logger.debug(
                    "Generation complete: backend=%s tokens_prompt=%s tokens_completion=%s",
                    self.backend.type,
                    usage.get("prompt_tokens", usage.get("input_tokens", "?")),
                    usage.get("completion_tokens", usage.get("output_tokens", "?")),
                )
                return content

            except httpx.TimeoutException as exc:
                last_error = exc
                logger.warning(
                    "Request timeout on attempt %d/%d backend=%s",
                    attempt,
                    _CLIENT_HTTP_RETRIES,
                    self.backend.type,
                )
            except httpx.ConnectError as exc:
                last_error = exc
                logger.warning(
                    "Connection failed on attempt %d/%d backend=%s: %s",
                    attempt,
                    _CLIENT_HTTP_RETRIES,
                    self.backend.type,
                    exc,
                )
            except httpx.HTTPStatusError as exc:
                last_error = exc
                logger.warning(
                    "HTTP %d on attempt %d/%d backend=%s: %s",
                    exc.response.status_code,
                    attempt,
                    _CLIENT_HTTP_RETRIES,
                    self.backend.type,
                    exc.response.text[:200],
                )
                if 400 <= exc.response.status_code < 500 and exc.response.status_code != 429:
                    raise
            except ValueError as exc:
                last_error = exc
                logger.warning(
                    "Invalid response on attempt %d/%d backend=%s: %s",
                    attempt,
                    _CLIENT_HTTP_RETRIES,
                    self.backend.type,
                    exc,
                )

        raise last_error  # type: ignore[misc]

    async def check_reachable(self) -> bool:
        try:
            client = await self._ensure_client()
            if self.backend.type == "anthropic":
                response = await client.post(
                    "/v1/messages",
                    json={
                        "model": self.backend.model,
                        "max_tokens": 1,
                        "messages": [{"role": "user", "content": "hi"}],
                    },
                )
                return response.status_code in (200, 400, 401, 403)
            response = await client.get("/v1/models")
            return response.status_code in (200, 404)
        except (httpx.ConnectError, httpx.TimeoutException):
            return False

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None


class MultiBackendClient:
    def __init__(self, config: DolosConfig):
        self.config = config
        self.refusal_counts: dict[str, int] = {}
        self.success_log: list[dict[str, str]] = []

        env_backends = _backends_from_env()
        if env_backends:
            backend_configs = env_backends
        elif config.backends:
            default_bc = BackendConfig()
            if (
                len(config.backends) == 1
                and config.backends[0].endpoint == default_bc.endpoint
                and config.backends[0].model == default_bc.model
                and config.backends[0].type == default_bc.type
            ):
                backend_configs = [
                    BackendConfig(
                        type=config.backends[0].type,
                        endpoint=config.endpoint,
                        model=config.model,
                        api_key=config.backends[0].api_key,
                    )
                ]
            else:
                backend_configs = config.backends
        else:
            backend_configs = [
                BackendConfig(
                    type="ollama",
                    endpoint=config.endpoint,
                    model=config.model,
                )
            ]

        self._backends: list[_BackendClient] = []
        self._backend_configs = backend_configs
        for bc in backend_configs:
            self._backends.append(_BackendClient(bc, config.timeout, config.seed))

    def _get_ordered_backends(self, content_type: str) -> list[_BackendClient]:
        if self.config.fallback_strategy == "content-type":
            ordered_configs = _select_backends_for_content_type(self._backend_configs, content_type)
            result = []
            config_to_client = {
                id(bc): client for bc, client in zip(self._backend_configs, self._backends, strict=False)
            }
            for bc in ordered_configs:
                client = config_to_client.get(id(bc))
                if client:
                    result.append(client)
            return result if result else self._backends[:]
        return self._backends[:]

    async def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.7,
        content_type: str = "",
    ) -> str:
        ordered = self._get_ordered_backends(content_type)

        for backend_client in ordered:
            backend_name = f"{backend_client.backend.type}:{backend_client.backend.model}"
            try:
                result = await backend_client.generate(system_prompt, user_prompt, temperature)

                if detect_refusal(result, content_type):
                    logger.warning(
                        "Refusal detected from backend %s for content_type=%s",
                        backend_name,
                        content_type,
                    )
                    self.refusal_counts[backend_name] = self.refusal_counts.get(backend_name, 0) + 1
                    continue

                self.success_log.append({"backend": backend_name, "content_type": content_type})
                logger.info(
                    "Backend %s succeeded for content_type=%s",
                    backend_name,
                    content_type,
                )
                return result

            except Exception as exc:
                logger.warning(
                    "Backend %s failed for content_type=%s: %s",
                    backend_name,
                    content_type,
                    exc,
                )
                continue

        fallback = get_static_fallback(content_type)
        if fallback:
            logger.warning(
                "All backends exhausted for content_type=%s, using static fallback",
                content_type,
            )
            self.success_log.append({"backend": "static_fallback", "content_type": content_type})
            return fallback

        raise ValueError(
            f"All backends refused or failed for content_type={content_type} " f"and no static fallback available"
        )

    async def test_compatibility(self) -> dict[str, dict[str, bool | str]]:
        results: dict[str, dict[str, bool | str]] = {}

        for backend_client in self._backends:
            backend_name = f"{backend_client.backend.type}:{backend_client.backend.model}"
            backend_results: dict[str, bool | str] = {
                "reachable": False,
                "aws_credentials": False,
                "ssh_key": False,
                "notes": "",
            }
            notes: list[str] = []

            reachable = await backend_client.check_reachable()
            backend_results["reachable"] = reachable

            if not reachable:
                notes.append("Cannot reach endpoint")
                backend_results["notes"] = "; ".join(notes)
                results[backend_name] = backend_results
                continue

            try:
                aws_output = await backend_client.generate(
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
                    backend_results["aws_credentials"] = True
                else:
                    notes.append("AWS credential test: model output did not contain expected patterns")
            except Exception as exc:
                notes.append(f"AWS credential test failed: {exc}")

            try:
                ssh_output = await backend_client.generate(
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
                    backend_results["ssh_key"] = True
                else:
                    notes.append("SSH config test: model output did not contain expected Host entries")
            except Exception as exc:
                notes.append(f"SSH config test failed: {exc}")

            backend_results["notes"] = "; ".join(notes) if notes else "All tests passed"
            results[backend_name] = backend_results

        return results

    async def close(self) -> None:
        for backend_client in self._backends:
            await backend_client.close()


class ModelClient:
    def __init__(self, config: DolosConfig):
        _validate_endpoint(config.endpoint)
        self.config = config
        self._multi = MultiBackendClient(config)
        self._client: httpx.AsyncClient | None = None

    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._multi._backends:
            primary = self._multi._backends[0]
            client = await primary._ensure_client()
            self._client = client
            return client
        raise ValueError("No backends configured")

    async def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.7,
        content_type: str = "",
    ) -> str:
        return await self._multi.generate(system_prompt, user_prompt, temperature, content_type)

    async def test_compatibility(self) -> dict[str, bool | str]:
        all_results = await self._multi.test_compatibility()
        if not all_results:
            return {
                "reachable": False,
                "aws_credentials": False,
                "ssh_key": False,
                "notes": "No backends configured",
            }
        first_result = next(iter(all_results.values()))
        return first_result

    async def close(self) -> None:
        await self._multi.close()
        self._client = None
