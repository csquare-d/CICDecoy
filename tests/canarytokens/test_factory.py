import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))

from lib.canarytokens.factory import (
    DEFAULT_API_URL,
    SUPPORTED_TOKEN_TYPES,
    CanaryToken,
    CanarytokensFactory,
)


@pytest.fixture
def factory():
    return CanarytokensFactory(
        api_url="https://canarytokens.example.com",
        auth_token="test-auth-token",
    )


@pytest.fixture
def factory_no_auth():
    return CanarytokensFactory()


def _mock_response(status_code=200, json_data=None):
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status_code
    resp.headers = {}
    resp.json.return_value = json_data or {}
    resp.raise_for_status = MagicMock()
    if status_code >= 400:
        resp.raise_for_status.side_effect = httpx.HTTPStatusError("error", request=MagicMock(), response=resp)
    return resp


class TestCanarytokensFactory:
    async def test_default_api_url(self, factory_no_auth):
        assert factory_no_auth.api_url == DEFAULT_API_URL

    async def test_custom_api_url(self, factory):
        assert factory.api_url == "https://canarytokens.example.com"

    async def test_create_token_aws_keys(self, factory):
        mock_resp = _mock_response(
            json_data={
                "canarytoken": {"canarytoken": "tok-abc123"},
                "token_url": "https://canarytokens.example.com/tok/abc123",
                "token_value": "AKIAIOSFODNN7EXAMPLE",
                "created_at": "2026-01-15T10:00:00Z",
            }
        )
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.is_closed = False
        mock_client.request = AsyncMock(return_value=mock_resp)
        factory._client = mock_client

        token = await factory.create_token(
            token_type="aws_keys",
            memo="ssh-bastion-01:sess-001:/home/deploy/.aws/credentials",
        )

        assert isinstance(token, CanaryToken)
        assert token.token_id == "tok-abc123"
        assert token.token_type == "aws_keys"
        assert token.memo == "ssh-bastion-01:sess-001:/home/deploy/.aws/credentials"
        assert token.token_value == "AKIAIOSFODNN7EXAMPLE"
        assert token.triggered is False

        call_args = mock_client.request.call_args
        assert call_args[0][0] == "POST"
        assert "/api/v1/canarytoken/create" in call_args[0][1]
        payload = call_args[1]["json"]
        assert payload["type"] == "aws_keys"
        assert payload["auth_token"] == "test-auth-token"

    async def test_create_token_dns(self, factory):
        mock_resp = _mock_response(
            json_data={
                "canarytoken": {"canarytoken": "tok-dns-456"},
                "token_url": "https://abc123.canarytokens.example.com",
                "token_value": "",
            }
        )
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.is_closed = False
        mock_client.request = AsyncMock(return_value=mock_resp)
        factory._client = mock_client

        token = await factory.create_token(token_type="dns", memo="test:sess:path")

        assert token.token_id == "tok-dns-456"
        assert token.token_type == "dns"

    async def test_create_token_unsupported_type(self, factory):
        with pytest.raises(ValueError, match="Unsupported token type"):
            await factory.create_token(token_type="invalid_type", memo="test")

    async def test_create_token_no_auth(self, factory_no_auth):
        mock_resp = _mock_response(
            json_data={
                "canarytoken": {"canarytoken": "tok-free-789"},
                "token_url": "",
                "token_value": "",
            }
        )
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.is_closed = False
        mock_client.request = AsyncMock(return_value=mock_resp)
        factory_no_auth._client = mock_client

        await factory_no_auth.create_token(token_type="web_bug", memo="test")

        call_payload = mock_client.request.call_args[1]["json"]
        assert "auth_token" not in call_payload

    async def test_delete_token(self, factory):
        mock_resp = _mock_response(json_data={"result": "success"})
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.is_closed = False
        mock_client.request = AsyncMock(return_value=mock_resp)
        factory._client = mock_client

        await factory.delete_token("tok-abc123")

        call_args = mock_client.request.call_args
        assert call_args[0][0] == "POST"
        assert "/api/v1/canarytoken/delete" in call_args[0][1]
        payload = call_args[1]["json"]
        assert payload["token_id"] == "tok-abc123"

    async def test_list_tokens(self, factory):
        mock_resp = _mock_response(
            json_data={
                "tokens": [
                    {
                        "canarytoken": "tok-1",
                        "kind": "aws_keys",
                        "memo": "decoy-1:sess-1:path-1",
                        "token_url": "",
                        "token_value": "AKIAEXAMPLE1",
                        "created_at": "2026-01-10T00:00:00Z",
                        "triggered": False,
                    },
                    {
                        "canarytoken": "tok-2",
                        "kind": "dns",
                        "memo": "decoy-2:sess-2:path-2",
                        "token_url": "https://tok2.example.com",
                        "token_value": "",
                        "created_at": "2026-01-11T00:00:00Z",
                        "triggered": True,
                    },
                ]
            }
        )
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.is_closed = False
        mock_client.request = AsyncMock(return_value=mock_resp)
        factory._client = mock_client

        tokens = await factory.list_tokens()

        assert len(tokens) == 2
        assert tokens[0].token_id == "tok-1"
        assert tokens[0].token_type == "aws_keys"
        assert tokens[1].triggered is True

    async def test_rate_limit_retry(self, factory):
        rate_limited_resp = MagicMock(spec=httpx.Response)
        rate_limited_resp.status_code = 429
        rate_limited_resp.headers = {"Retry-After": "0.01"}

        success_resp = _mock_response(json_data={"canarytoken": {"canarytoken": "tok-retry"}})

        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.is_closed = False
        mock_client.request = AsyncMock(side_effect=[rate_limited_resp, success_resp])
        factory._client = mock_client

        token = await factory.create_token(token_type="web_bug", memo="test")

        assert token.token_id == "tok-retry"
        assert mock_client.request.call_count == 2

    async def test_close(self, factory):
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.is_closed = False
        factory._client = mock_client

        await factory.close()

        mock_client.aclose.assert_called_once()

    async def test_all_supported_types(self):
        expected = {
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
        assert SUPPORTED_TOKEN_TYPES == expected

    async def test_transport_error_retry(self, factory):
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.is_closed = False

        success_resp = _mock_response(json_data={"canarytoken": {"canarytoken": "tok-recover"}})
        mock_client.request = AsyncMock(
            side_effect=[
                httpx.ConnectError("connection refused"),
                success_resp,
            ]
        )
        factory._client = mock_client

        token = await factory.create_token(token_type="dns", memo="test")
        assert token.token_id == "tok-recover"
