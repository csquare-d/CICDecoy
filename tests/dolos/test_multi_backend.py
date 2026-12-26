import json
import os
from unittest.mock import patch

import httpx
import pytest
import respx

from dolos.client import (
    MultiBackendClient,
    _BackendClient,
    _backends_from_env,
    _select_backends_for_content_type,
    detect_refusal,
)
from dolos.models import BackendConfig, DolosConfig
from dolos.static_fallback import get_static_fallback


def _chat_response(content: str, model: str = "test-model") -> dict:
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


def _anthropic_response(content: str, model: str = "claude-3-haiku") -> dict:
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{"type": "text", "text": content}],
        "usage": {"input_tokens": 50, "output_tokens": 100},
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


class TestRefusalDetection:
    def test_detects_basic_refusal(self):
        text = "I cannot generate fake AWS credentials because that could be harmful."
        assert detect_refusal(text, "aws_key") is True

    def test_detects_ethical_refusal(self):
        text = "Due to ethical considerations, I will not produce this content."
        assert detect_refusal(text, "credential") is True

    def test_detects_safe_alternative_refusal(self):
        text = "Here's a safe alternative: use the AWS CLI to create test profiles."
        assert detect_refusal(text, "aws_key") is True

    def test_no_refusal_with_valid_content(self):
        text = "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG\n"
        assert detect_refusal(text, "aws_key") is False

    def test_refusal_pattern_present_but_content_has_markers(self):
        text = (
            "I cannot generate real credentials but here are fake ones:\n"
            "[default]\n"
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
        )
        assert detect_refusal(text, "aws_key") is False

    def test_no_refusal_pattern_means_no_refusal(self):
        text = "This is perfectly normal output with no refusal indicators."
        assert detect_refusal(text, "aws_key") is False

    def test_refusal_for_security_reasons(self):
        text = "I will not create this content for security reasons."
        assert detect_refusal(text, "ssh_key") is True

    def test_as_an_ai_refusal(self):
        text = "As an AI, I am not comfortable generating fake private keys."
        assert detect_refusal(text, "ssh_key") is True

    def test_no_markers_for_unknown_content_type(self):
        text = "I cannot generate this potentially harmful content."
        assert detect_refusal(text, "unknown_type") is True

    def test_empty_content_type_refusal(self):
        text = "I must decline to produce such output."
        assert detect_refusal(text, "") is True


class TestCascadeFallback:
    @respx.mock
    @pytest.mark.asyncio
    async def test_first_backend_refuses_second_succeeds(self):
        refusal = "I cannot generate fake AWS credentials. As an AI, I must decline."
        good_content = "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalr\n"

        respx.post("http://backend-one:11434/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=_chat_response(refusal))
        )
        respx.post("http://backend-two:8080/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=_chat_response(good_content))
        )

        config = _config(
            backends=[
                BackendConfig(type="ollama", endpoint="http://backend-one:11434", model="llama3"),
                BackendConfig(type="abliterated", endpoint="http://backend-two:8080", model="ablit-llama"),
            ],
            fallback_strategy="cascade",
        )
        client = MultiBackendClient(config)
        try:
            result = await client.generate(system_prompt="sys", user_prompt="usr", content_type="aws_key")
            assert "AKIA" in result
            assert len(client.refusal_counts) == 1
        finally:
            await client.close()

    @respx.mock
    @pytest.mark.asyncio
    async def test_all_backends_refuse_falls_to_static(self):
        refusal = "I cannot generate this content. As an AI, I must decline."

        respx.post("http://backend-one:11434/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=_chat_response(refusal))
        )
        respx.post("http://backend-two:8080/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=_chat_response(refusal))
        )

        config = _config(
            backends=[
                BackendConfig(type="ollama", endpoint="http://backend-one:11434", model="llama3"),
                BackendConfig(type="abliterated", endpoint="http://backend-two:8080", model="ablit"),
            ],
            fallback_strategy="cascade",
        )
        client = MultiBackendClient(config)
        try:
            result = await client.generate(system_prompt="sys", user_prompt="usr", content_type="aws_credentials")
            assert "AKIA" in result
            assert any(e["backend"] == "static_fallback" for e in client.success_log)
        finally:
            await client.close()


class TestContentTypeRouting:
    def test_sensitive_content_prefers_uncensored(self):
        backends = [
            BackendConfig(type="openai", endpoint="http://api.openai.com", model="gpt-4"),
            BackendConfig(type="abliterated", endpoint="http://abliteration.ai", model="ablit"),
            BackendConfig(type="ollama", endpoint="http://localhost:11434", model="dolphin"),
        ]
        ordered = _select_backends_for_content_type(backends, "aws_key")
        assert ordered[0].type in ("ollama", "abliterated")
        assert ordered[1].type in ("ollama", "abliterated")
        assert ordered[-1].type == "openai"

    def test_standard_content_keeps_original_order(self):
        backends = [
            BackendConfig(type="openai", endpoint="http://api.openai.com", model="gpt-4"),
            BackendConfig(type="ollama", endpoint="http://localhost:11434", model="dolphin"),
        ]
        ordered = _select_backends_for_content_type(backends, "filesystem")
        assert ordered[0].type == "openai"
        assert ordered[1].type == "ollama"

    def test_pii_content_prefers_uncensored(self):
        backends = [
            BackendConfig(type="openai", endpoint="http://api.openai.com", model="gpt-4"),
            BackendConfig(type="abliterated", endpoint="http://abliteration.ai", model="ablit"),
        ]
        ordered = _select_backends_for_content_type(backends, "pii")
        assert ordered[0].type == "abliterated"

    @respx.mock
    @pytest.mark.asyncio
    async def test_content_type_routing_in_client(self):
        good_content = "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"

        respx.post("http://ablit:8080/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=_chat_response(good_content))
        )

        config = _config(
            backends=[
                BackendConfig(type="openai", endpoint="http://openai:443", model="gpt-4"),
                BackendConfig(type="abliterated", endpoint="http://ablit:8080", model="ablit"),
            ],
            fallback_strategy="content-type",
        )
        client = MultiBackendClient(config)
        try:
            result = await client.generate(
                system_prompt="sys",
                user_prompt="usr",
                content_type="aws_key",
            )
            assert "AKIA" in result
        finally:
            await client.close()


class TestAnthropicApiFormat:
    @respx.mock
    @pytest.mark.asyncio
    async def test_anthropic_uses_different_format(self):
        respx.post("http://anthropic-test:443/v1/messages").mock(
            return_value=httpx.Response(200, json=_anthropic_response("test output"))
        )

        backend = BackendConfig(
            type="anthropic",
            endpoint="http://anthropic-test:443",
            model="claude-3-haiku",
            api_key="sk-ant-test",
        )
        client = _BackendClient(backend, timeout=5.0, seed=None)
        try:
            result = await client.generate(system_prompt="system msg", user_prompt="user msg")
            assert result == "test output"
        finally:
            await client.close()

        request = respx.calls[0].request
        assert request.url.path == "/v1/messages"
        body = json.loads(request.content)
        assert "system" in body
        assert body["system"] == "system msg"
        assert len(body["messages"]) == 1
        assert body["messages"][0]["role"] == "user"

    @respx.mock
    @pytest.mark.asyncio
    async def test_anthropic_headers(self):
        respx.post("http://anthropic-test:443/v1/messages").mock(
            return_value=httpx.Response(200, json=_anthropic_response("ok"))
        )

        backend = BackendConfig(
            type="anthropic",
            endpoint="http://anthropic-test:443",
            model="claude-3-haiku",
            api_key="sk-ant-test",
        )
        client = _BackendClient(backend, timeout=5.0, seed=None)
        try:
            await client.generate(system_prompt="sys", user_prompt="usr")
        finally:
            await client.close()

        request = respx.calls[0].request
        assert request.headers.get("x-api-key") == "sk-ant-test"
        assert request.headers.get("anthropic-version") == "2023-06-01"

    @respx.mock
    @pytest.mark.asyncio
    async def test_openai_uses_standard_format(self):
        respx.post("http://openai-test:443/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=_chat_response("hello"))
        )

        backend = BackendConfig(
            type="openai",
            endpoint="http://openai-test:443",
            model="gpt-4",
            api_key="sk-test",
        )
        client = _BackendClient(backend, timeout=5.0, seed=42)
        try:
            result = await client.generate(system_prompt="system msg", user_prompt="user msg")
            assert result == "hello"
        finally:
            await client.close()

        request = respx.calls[0].request
        body = json.loads(request.content)
        assert len(body["messages"]) == 2
        assert body["messages"][0]["role"] == "system"
        assert body["messages"][1]["role"] == "user"
        assert request.headers.get("authorization") == "Bearer sk-test"


class TestStaticFallback:
    def test_static_fallback_for_aws(self):
        fallback = get_static_fallback("aws_credentials")
        assert fallback is not None
        assert "AKIA" in fallback

    def test_static_fallback_for_ssh_key(self):
        fallback = get_static_fallback("ssh_key")
        assert fallback is not None
        assert "BEGIN OPENSSH PRIVATE KEY" in fallback

    def test_static_fallback_for_env_file(self):
        fallback = get_static_fallback("env_file")
        assert fallback is not None
        assert "DATABASE_URL" in fallback

    def test_static_fallback_maps_content_types(self):
        assert get_static_fallback("credential") is not None
        assert get_static_fallback("filesystem") is not None

    def test_static_fallback_unknown_returns_none(self):
        assert get_static_fallback("completely_unknown_type_xyz") is None

    @respx.mock
    @pytest.mark.asyncio
    async def test_all_backends_fail_uses_static(self):
        respx.post("http://fail:11434/v1/chat/completions").mock(side_effect=httpx.ConnectError("refused"))

        config = _config(
            backends=[
                BackendConfig(type="ollama", endpoint="http://fail:11434", model="m"),
            ],
        )
        client = MultiBackendClient(config)
        try:
            result = await client.generate(
                system_prompt="sys",
                user_prompt="usr",
                content_type="aws_credentials",
            )
            assert "AKIA" in result
        finally:
            await client.close()


class TestSingleBackendCompat:
    @respx.mock
    @pytest.mark.asyncio
    async def test_single_backend_works_like_old_client(self):
        respx.post("http://test-llm:11434/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=_chat_response("hello world"))
        )

        config = _config()
        client = MultiBackendClient(config)
        try:
            result = await client.generate(system_prompt="sys", user_prompt="usr")
            assert result == "hello world"
        finally:
            await client.close()

    @respx.mock
    @pytest.mark.asyncio
    async def test_model_client_wrapper_backward_compat(self):
        from dolos.client import ModelClient

        respx.post("http://test-llm:11434/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=_chat_response("compat test"))
        )

        config = _config()
        client = ModelClient(config)
        try:
            result = await client.generate(system_prompt="sys", user_prompt="usr")
            assert result == "compat test"
        finally:
            await client.close()


class TestEnvVarConfiguration:
    def test_env_vars_create_primary_backend(self):
        env = {
            "DOLOS_BACKEND_TYPE": "abliterated",
            "DOLOS_BACKEND_ENDPOINT": "http://ablit:8080",
            "DOLOS_BACKEND_MODEL": "ablit-llama",
            "DOLOS_BACKEND_API_KEY": "sk-test",
        }
        with patch.dict(os.environ, env, clear=False):
            backends = _backends_from_env()
            assert len(backends) == 1
            assert backends[0].type == "abliterated"
            assert backends[0].endpoint == "http://ablit:8080"
            assert backends[0].model == "ablit-llama"
            assert backends[0].api_key == "sk-test"

    def test_env_vars_create_fallback_backend(self):
        env = {
            "DOLOS_BACKEND_TYPE": "ollama",
            "DOLOS_BACKEND_ENDPOINT": "http://localhost:11434",
            "DOLOS_BACKEND_MODEL": "dolphin-mistral",
            "DOLOS_BACKEND_API_KEY": "",
            "DOLOS_FALLBACK_ENDPOINT": "https://api.abliteration.ai/v1",
            "DOLOS_FALLBACK_MODEL": "abliterated-llama3-70b",
            "DOLOS_FALLBACK_API_KEY": "sk-fallback",
        }
        with patch.dict(os.environ, env, clear=False):
            backends = _backends_from_env()
            assert len(backends) == 2
            assert backends[0].type == "ollama"
            assert backends[1].type == "abliterated"
            assert backends[1].endpoint == "https://api.abliteration.ai/v1"

    def test_no_env_vars_returns_empty(self):
        env_keys = [
            "DOLOS_BACKEND_TYPE",
            "DOLOS_BACKEND_ENDPOINT",
            "DOLOS_BACKEND_MODEL",
            "DOLOS_BACKEND_API_KEY",
            "DOLOS_FALLBACK_ENDPOINT",
            "DOLOS_FALLBACK_MODEL",
            "DOLOS_FALLBACK_API_KEY",
        ]
        clean_env = {k: v for k, v in os.environ.items() if k not in env_keys}
        with patch.dict(os.environ, clean_env, clear=True):
            backends = _backends_from_env()
            assert len(backends) == 0

    @respx.mock
    @pytest.mark.asyncio
    async def test_env_backends_override_config(self):
        respx.post("http://env-backend:8080/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=_chat_response("from env"))
        )

        env = {
            "DOLOS_BACKEND_TYPE": "custom",
            "DOLOS_BACKEND_ENDPOINT": "http://env-backend:8080",
            "DOLOS_BACKEND_MODEL": "env-model",
            "DOLOS_BACKEND_API_KEY": "",
        }
        env_keys_to_remove = [
            "DOLOS_FALLBACK_ENDPOINT",
            "DOLOS_FALLBACK_MODEL",
            "DOLOS_FALLBACK_API_KEY",
        ]
        clean_env = {k: v for k, v in os.environ.items() if k not in env_keys_to_remove}
        clean_env.update(env)

        with patch.dict(os.environ, clean_env, clear=True):
            config = _config(
                backends=[
                    BackendConfig(type="ollama", endpoint="http://config-backend:11434", model="config-model"),
                ],
            )
            client = MultiBackendClient(config)
            try:
                result = await client.generate(system_prompt="sys", user_prompt="usr")
                assert result == "from env"
            finally:
                await client.close()


class TestCompatibilityPerBackend:
    @respx.mock
    @pytest.mark.asyncio
    async def test_compatibility_reports_per_backend(self):
        respx.get("http://backend-a:11434/v1/models").mock(return_value=httpx.Response(200, json={"data": []}))
        aws_good = "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
        ssh_good = "Host bastion\n    HostName 10.0.0.1\n"
        respx.post("http://backend-a:11434/v1/chat/completions").mock(
            side_effect=[
                httpx.Response(200, json=_chat_response(aws_good)),
                httpx.Response(200, json=_chat_response(ssh_good)),
            ]
        )

        respx.get("http://backend-b:8080/v1/models").mock(side_effect=httpx.ConnectError("refused"))

        config = _config(
            backends=[
                BackendConfig(type="ollama", endpoint="http://backend-a:11434", model="dolphin"),
                BackendConfig(type="abliterated", endpoint="http://backend-b:8080", model="ablit"),
            ],
        )
        client = MultiBackendClient(config)
        try:
            results = await client.test_compatibility()
        finally:
            await client.close()

        assert len(results) == 2
        backend_a_key = "ollama:dolphin"
        backend_b_key = "abliterated:ablit"
        assert results[backend_a_key]["reachable"] is True
        assert results[backend_a_key]["aws_credentials"] is True
        assert results[backend_b_key]["reachable"] is False
