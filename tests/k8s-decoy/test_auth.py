import base64
import json
import sys
from pathlib import Path

import pytest

_K8S_DECOY_DIR = Path(__file__).resolve().parents[2] / "k8s-decoy"
if str(_K8S_DECOY_DIR) not in sys.path:
    sys.path.insert(0, str(_K8S_DECOY_DIR))

from auth import extract_auth_info


class _FakeRequest:
    def __init__(self, headers=None):
        self.headers = headers or {}


class TestBearerTokenExtraction:
    def test_bearer_token_extracted(self):
        req = _FakeRequest({"authorization": "Bearer abc123def456ghi789"})
        info = extract_auth_info(req)
        assert info["method"] == "bearer_token"
        assert info["token"] == "abc123def456ghi789"
        assert info["token_preview"] == "abc123def456..."

    def test_short_bearer_token(self):
        req = _FakeRequest({"authorization": "Bearer short"})
        info = extract_auth_info(req)
        assert info["method"] == "bearer_token"
        assert info["token_preview"] == "short"

    def test_case_insensitive_bearer(self):
        req = _FakeRequest({"authorization": "bearer mytoken12345678"})
        info = extract_auth_info(req)
        assert info["method"] == "bearer_token"


class TestJWTDecoding:
    def _make_jwt(self, claims):
        header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256"}).encode()).decode().rstrip("=")
        payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
        signature = base64.urlsafe_b64encode(b"fakesig").decode().rstrip("=")
        return f"{header}.{payload}.{signature}"

    def test_jwt_claims_extracted(self):
        claims = {
            "sub": "system:serviceaccount:production:api-server",
            "iss": "kubernetes/serviceaccount",
            "aud": ["https://kubernetes.default.svc"],
            "kubernetes.io/serviceaccount/namespace": "production",
            "kubernetes.io/serviceaccount/service-account.name": "api-server",
        }
        token = self._make_jwt(claims)
        req = _FakeRequest({"authorization": f"Bearer {token}"})
        info = extract_auth_info(req)
        assert info["method"] == "service_account_token"
        assert info["jwt_claims"]["sub"] == claims["sub"]
        assert info["jwt_claims"]["namespace"] == "production"
        assert info["jwt_claims"]["service_account"] == "api-server"

    def test_non_jwt_bearer_no_claims(self):
        req = _FakeRequest({"authorization": "Bearer plaintoken"})
        info = extract_auth_info(req)
        assert info["jwt_claims"] is None


class TestClientCertAuth:
    def test_cert_cn_extracted(self):
        req = _FakeRequest(
            {
                "x-ssl-client-cn": "admin@acme.io",
                "x-ssl-client-org": "system:masters",
            }
        )
        info = extract_auth_info(req)
        assert info["method"] == "client_certificate"
        assert info["cert_cn"] == "admin@acme.io"
        assert info["cert_org"] == "system:masters"


class TestAnonymousAccess:
    def test_no_auth_is_anonymous(self):
        req = _FakeRequest({})
        info = extract_auth_info(req)
        assert info["method"] == "anonymous"
        assert info["token"] is None
        assert info["cert_cn"] is None


class TestAuthEmission:
    @pytest.mark.asyncio
    async def test_bearer_auth_emits_event(self, client, app):
        resp = await client.get(
            "/api/v1/namespaces",
            headers={"Authorization": "Bearer attackertoken123"},
        )
        assert resp.status_code == 200
        emit_calls = app.state.emitter.emit.call_args_list
        auth_calls = [c for c in emit_calls if c.args[0] == "auth.attempt"]
        assert len(auth_calls) >= 1

    @pytest.mark.asyncio
    async def test_anonymous_access_emits_event(self, client, app):
        resp = await client.get("/version")
        assert resp.status_code == 200
        emit_calls = app.state.emitter.emit.call_args_list
        auth_calls = [c for c in emit_calls if c.args[0] == "auth.attempt"]
        assert len(auth_calls) >= 1
