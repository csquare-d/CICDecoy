import hashlib
import hmac
import json
import os
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))

from lib.canarytokens.webhook import (
    build_trigger_event,
    parse_memo,
    router,
    set_nats_connection,
)


@pytest.fixture
def app():
    _app = FastAPI()
    _app.include_router(router)
    return _app


@pytest.fixture
def async_client(app):
    transport = ASGITransport(app=app)
    return AsyncClient(transport=transport, base_url="http://testserver")


SAMPLE_PAYLOAD = {
    "manage_url": "https://canarytokens.org/manage?token=abc123",
    "memo": "ssh-bastion-01:session-abc:home/deploy/.aws/credentials",
    "additional_data": {
        "src_ip": "198.51.100.7",
        "useragent": "aws-cli/2.0",
        "referer": "",
        "location": "New York, US",
    },
    "channel": "HTTP",
    "time": "2026-01-15 15:17:00",
    "token_type": "aws_keys",
}


class TestParseMemo:
    def test_full_memo(self):
        result = parse_memo("ssh-bastion-01:session-abc:home/deploy/.aws/credentials")
        assert result["decoy_name"] == "ssh-bastion-01"
        assert result["session_id"] == "session-abc"
        assert result["file_path"] == "home/deploy/.aws/credentials"

    def test_two_part_memo(self):
        result = parse_memo("decoy-1:path/to/file")
        assert result["decoy_name"] == "decoy-1"
        assert result["session_id"] == "path/to/file"
        assert result["file_path"] == ""

    def test_single_part_memo(self):
        result = parse_memo("just-a-name")
        assert result["decoy_name"] == "just-a-name"
        assert result["session_id"] == ""
        assert result["file_path"] == ""

    def test_empty_memo(self):
        result = parse_memo("")
        assert result["decoy_name"] == ""

    def test_colon_in_path(self):
        result = parse_memo("decoy:sess:/etc/passwd:extra")
        assert result["file_path"] == "/etc/passwd:extra"


class TestBuildTriggerEvent:
    def test_full_payload(self):
        event = build_trigger_event(SAMPLE_PAYLOAD)

        assert event["event_type"] == "honeytoken.external_trigger"
        assert event["severity"] == "critical"
        assert event["decoy_name"] == "ssh-bastion-01"
        assert event["session_id"] == "session-abc"
        assert event["file_path"] == "home/deploy/.aws/credentials"
        assert event["source_ip"] == "198.51.100.7"
        assert event["user_agent"] == "aws-cli/2.0"
        assert event["location"] == "New York, US"
        assert event["token_type"] == "aws_keys"
        assert event["channel"] == "HTTP"

        technique_ids = {t["technique_id"] for t in event["mitre_techniques"]}
        assert "T1552.001" in technique_ids
        assert "T1078" in technique_ids

    def test_missing_additional_data(self):
        payload = {"memo": "d:s:p", "token_type": "dns"}
        event = build_trigger_event(payload)

        assert event["source_ip"] == ""
        assert event["user_agent"] == ""

    def test_empty_payload(self):
        event = build_trigger_event({})
        assert event["event_type"] == "honeytoken.external_trigger"
        assert event["severity"] == "critical"


class TestWebhookEndpoint:
    async def test_valid_webhook(self, async_client):
        mock_nc = AsyncMock()
        mock_js = AsyncMock()
        set_nats_connection(mock_nc, mock_js)

        with patch.dict(os.environ, {"CANARYTOKENS_WEBHOOK_SECRET": ""}, clear=False):
            resp = await async_client.post(
                "/api/webhook/canarytoken",
                json=SAMPLE_PAYLOAD,
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["event_type"] == "honeytoken.external_trigger"

        mock_js.publish.assert_called_once()
        call_args = mock_js.publish.call_args
        assert call_args[0][0] == "cicdecoy.honeytoken.external_trigger"
        published_event = json.loads(call_args[0][1])
        assert published_event["decoy_name"] == "ssh-bastion-01"
        assert published_event["severity"] == "critical"

    async def test_valid_hmac(self, async_client):
        mock_nc = AsyncMock()
        set_nats_connection(mock_nc)

        secret = "test-webhook-secret"
        payload_bytes = json.dumps(SAMPLE_PAYLOAD).encode()
        signature = hmac.new(secret.encode(), payload_bytes, hashlib.sha256).hexdigest()

        with patch.dict(os.environ, {"CANARYTOKENS_WEBHOOK_SECRET": secret}, clear=False):
            resp = await async_client.post(
                "/api/webhook/canarytoken",
                content=payload_bytes,
                headers={
                    "Content-Type": "application/json",
                    "X-Canarytoken-Hmac": signature,
                },
            )

        assert resp.status_code == 200

    async def test_invalid_hmac(self, async_client):
        secret = "test-webhook-secret"

        with patch.dict(os.environ, {"CANARYTOKENS_WEBHOOK_SECRET": secret}, clear=False):
            resp = await async_client.post(
                "/api/webhook/canarytoken",
                json=SAMPLE_PAYLOAD,
                headers={"X-Canarytoken-Hmac": "invalid-signature"},
            )

        assert resp.status_code == 401

    async def test_missing_hmac_when_required(self, async_client):
        secret = "test-webhook-secret"

        with patch.dict(os.environ, {"CANARYTOKENS_WEBHOOK_SECRET": secret}, clear=False):
            resp = await async_client.post(
                "/api/webhook/canarytoken",
                json=SAMPLE_PAYLOAD,
            )

        assert resp.status_code == 401

    async def test_invalid_json(self, async_client):
        with patch.dict(os.environ, {"CANARYTOKENS_WEBHOOK_SECRET": ""}, clear=False):
            resp = await async_client.post(
                "/api/webhook/canarytoken",
                content=b"not-json",
                headers={"Content-Type": "application/json"},
            )

        assert resp.status_code == 400

    async def test_nats_fallback_to_core(self, async_client):
        mock_nc = AsyncMock()
        set_nats_connection(mock_nc, js=None)

        with patch.dict(os.environ, {"CANARYTOKENS_WEBHOOK_SECRET": ""}, clear=False):
            resp = await async_client.post(
                "/api/webhook/canarytoken",
                json=SAMPLE_PAYLOAD,
            )

        assert resp.status_code == 200
        mock_nc.publish.assert_called_once()

    async def test_no_nats_connection(self, async_client):
        from lib.canarytokens import webhook

        webhook._nats_connection = None

        with patch.dict(os.environ, {"CANARYTOKENS_WEBHOOK_SECRET": ""}, clear=False):
            resp = await async_client.post(
                "/api/webhook/canarytoken",
                json=SAMPLE_PAYLOAD,
            )

        assert resp.status_code == 200
