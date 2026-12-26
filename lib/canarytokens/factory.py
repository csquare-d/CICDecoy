import asyncio
import logging
import time
from dataclasses import dataclass

import httpx

logger = logging.getLogger("cicdecoy.canarytokens.factory")

SUPPORTED_TOKEN_TYPES = frozenset(
    {
        "aws_keys",
        "dns",
        "web_bug",
        "cloned_web",
        "pdf",
        "msword",
        "msexcel",
        "kubeconfig",
        "wireguard",
        "slack_api",
        "mysql_dump",
        "custom_exe",
    }
)

DEFAULT_API_URL = "https://canarytokens.org"

MAX_RETRIES = 3
RETRY_BACKOFF_BASE = 1.0
RATE_LIMIT_STATUS = 429


@dataclass
class CanaryToken:
    token_id: str
    token_type: str
    memo: str
    token_url: str = ""
    token_value: str = ""
    created_at: str = ""
    triggered: bool = False


class CanarytokensFactory:
    def __init__(self, api_url: str = "", auth_token: str = ""):
        self.api_url = (api_url or DEFAULT_API_URL).rstrip("/")
        self.auth_token = auth_token
        self._client: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            headers = {}
            if self.auth_token:
                headers["Authorization"] = f"Bearer {self.auth_token}"
            self._client = httpx.AsyncClient(
                base_url=self.api_url,
                headers=headers,
                timeout=30.0,
            )
        return self._client

    async def _request_with_retry(self, method: str, path: str, **kwargs) -> httpx.Response:
        client = await self._get_client()
        last_exc: Exception | None = None
        for attempt in range(MAX_RETRIES):
            try:
                resp = await client.request(method, path, **kwargs)
                if resp.status_code == RATE_LIMIT_STATUS:
                    retry_after = float(resp.headers.get("Retry-After", RETRY_BACKOFF_BASE * (2**attempt)))
                    logger.warning(
                        "Rate limited by Canarytokens API, retrying in %.1fs",
                        retry_after,
                    )
                    await asyncio.sleep(retry_after)
                    continue
                resp.raise_for_status()
                return resp
            except httpx.HTTPStatusError:
                raise
            except (httpx.TransportError, httpx.TimeoutException) as exc:
                last_exc = exc
                wait = RETRY_BACKOFF_BASE * (2**attempt)
                logger.warning(
                    "Canarytokens API request failed (attempt %d/%d): %s, retrying in %.1fs",
                    attempt + 1,
                    MAX_RETRIES,
                    exc,
                    wait,
                )
                await asyncio.sleep(wait)
        raise last_exc or RuntimeError("All retries exhausted")

    async def create_token(self, token_type: str, memo: str, **kwargs) -> CanaryToken:
        if token_type not in SUPPORTED_TOKEN_TYPES:
            raise ValueError(
                f"Unsupported token type: {token_type!r}. "
                f"Must be one of: {', '.join(sorted(SUPPORTED_TOKEN_TYPES))}"
            )

        payload = {"type": token_type, "memo": memo, **kwargs}
        if self.auth_token:
            payload["auth_token"] = self.auth_token

        resp = await self._request_with_retry("POST", "/api/v1/canarytoken/create", json=payload)
        body = resp.json()

        return CanaryToken(
            token_id=body.get("canarytoken", {}).get("canarytoken", body.get("token_id", "")),
            token_type=token_type,
            memo=memo,
            token_url=body.get("token_url", ""),
            token_value=body.get("token_value", ""),
            created_at=body.get("created_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
            triggered=False,
        )

    async def delete_token(self, token_id: str) -> None:
        payload = {"token_id": token_id}
        if self.auth_token:
            payload["auth_token"] = self.auth_token

        await self._request_with_retry("POST", "/api/v1/canarytoken/delete", json=payload)
        logger.info("Deleted canarytoken %s", token_id)

    async def list_tokens(self) -> list[CanaryToken]:
        payload = {}
        if self.auth_token:
            payload["auth_token"] = self.auth_token

        resp = await self._request_with_retry("GET", "/api/v1/canarytoken/list", params=payload)
        body = resp.json()

        tokens = []
        for item in body.get("tokens", []):
            tokens.append(
                CanaryToken(
                    token_id=item.get("canarytoken", ""),
                    token_type=item.get("kind", ""),
                    memo=item.get("memo", ""),
                    token_url=item.get("token_url", ""),
                    token_value=item.get("token_value", ""),
                    created_at=item.get("created_at", ""),
                    triggered=item.get("triggered", False),
                )
            )
        return tokens

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None
