"""
Dolos engine integration tests.

Tests the full generation pipeline: template processing, model client
invocation, guardrail filtering, format validation, retry logic,
honeytoken marking, and post-generation consistency checks.
"""

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from dolos.engine import DolosEngine
from dolos.models import (
    DecoyProfile,
    DolosConfig,
    GeneratedArtifact,
    ProfileInfra,
    ProfileNetwork,
    ProfileOrg,
    TemplateSpec,
    ValidationRules,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _template(
    name: str = "bash_history",
    content_type: str = "filesystem",
    output_path: str = "home/deploy/.bash_history",
    honeytoken: bool = False,
    honeytoken_type: str = "",
    validation: ValidationRules | None = None,
) -> TemplateSpec:
    return TemplateSpec(
        name=name,
        description=f"Generate {name}",
        content_type=content_type,
        output_path=output_path,
        honeytoken=honeytoken,
        honeytoken_type=honeytoken_type,
        system_prompt="You are generating test content.",
        user_prompt=f"Generate a {name} file.",
        validation=validation or ValidationRules(),
    )


def _make_engine(
    dolos_config: DolosConfig,
    sample_profile: DecoyProfile,
    mock_client: AsyncMock,
    templates: list[TemplateSpec],
) -> DolosEngine:
    """Build a DolosEngine with the model client replaced by a mock."""
    engine = DolosEngine(config=dolos_config, profile=sample_profile)
    engine.client = mock_client
    engine.set_templates(templates)
    return engine


# ---------------------------------------------------------------------------
# Full pipeline
# ---------------------------------------------------------------------------


class TestFullPipeline:
    @pytest.mark.asyncio
    async def test_generates_artifacts_from_templates(
        self, dolos_config: DolosConfig, sample_profile: DecoyProfile, mock_model_client
    ):
        """The engine generates one artifact per template using the model client."""
        templates = [
            _template("bash_history"),
            _template("ssh_config", output_path="home/deploy/.ssh/config"),
        ]

        engine = _make_engine(dolos_config, sample_profile, mock_model_client, templates)
        artifacts = await engine.generate()

        assert len(artifacts) == 2
        assert all(isinstance(a, GeneratedArtifact) for a in artifacts)
        # Each template should have produced a call to the model
        assert mock_model_client.generate.call_count >= 2


# ---------------------------------------------------------------------------
# Model client invocation
# ---------------------------------------------------------------------------


class TestModelInvocation:
    @pytest.mark.asyncio
    async def test_calls_client_once_per_template(
        self, dolos_config: DolosConfig, sample_profile: DecoyProfile, mock_model_client
    ):
        """With no retries needed, the client is called exactly once per template."""
        templates = [_template("bash_history"), _template("env_file")]

        engine = _make_engine(dolos_config, sample_profile, mock_model_client, templates)
        await engine.generate()

        # One call per template (no retries)
        assert mock_model_client.generate.call_count == 2


# ---------------------------------------------------------------------------
# Guardrail application
# ---------------------------------------------------------------------------


class TestGuardrailApplication:
    @pytest.mark.asyncio
    async def test_applies_guardrail_to_each_response(
        self, dolos_config: DolosConfig, sample_profile: DecoyProfile, mock_model_client
    ):
        """The engine applies the guardrail filter to model output."""
        # Mock client returns content with an AI preamble
        mock_model_client.generate = AsyncMock(
            return_value="As an AI assistant, here is a bash history:\nls -la\nwhoami\n"
        )

        templates = [_template("bash_history")]
        engine = _make_engine(dolos_config, sample_profile, mock_model_client, templates)
        artifacts = await engine.generate()

        assert len(artifacts) == 1
        # The guardrail should have stripped the AI preamble
        assert "As an AI" not in artifacts[0].content
        assert "ls -la" in artifacts[0].content


# ---------------------------------------------------------------------------
# Format validation
# ---------------------------------------------------------------------------


class TestFormatValidation:
    @pytest.mark.asyncio
    async def test_validates_each_response(
        self, dolos_config: DolosConfig, sample_profile: DecoyProfile, mock_model_client
    ):
        """The engine validates generated content against template rules."""
        validation = ValidationRules(
            must_not_contain=["honeypot", "fake"],
        )
        templates = [_template("bash_history", validation=validation)]

        engine = _make_engine(dolos_config, sample_profile, mock_model_client, templates)
        artifacts = await engine.generate()

        # The canned bash_history response does not contain blocked words,
        # so validation should pass.
        assert len(artifacts) == 1
        assert artifacts[0].validation_passed is True


# ---------------------------------------------------------------------------
# Retry on validation failure
# ---------------------------------------------------------------------------


class TestRetryLogic:
    @pytest.mark.asyncio
    async def test_retries_on_validation_failure(self, dolos_config: DolosConfig, sample_profile: DecoyProfile):
        """Engine retries generation when first attempt fails validation.

        The first attempt returns content containing a blocklisted word
        that survives guardrail filtering (embedded in a config value,
        not on its own prose line). The second attempt returns clean content.
        """
        # "placeholder" in a config value survives the guardrail but
        # fails must_not_contain validation.
        bad_content = (
            "[default]\n"
            "aws_access_key_id = placeholder_key_not_real\n"
            "aws_secret_access_key = placeholder_secret_not_real\n"
        )
        good_content = (
            "[default]\n"
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        )

        client = AsyncMock()
        client.generate = AsyncMock(side_effect=[bad_content, good_content])
        client.close = AsyncMock()

        validation = ValidationRules(
            must_not_contain=["placeholder"],
        )
        templates = [
            _template(
                "aws_credentials",
                content_type="credential",
                output_path="home/deploy/.aws/credentials",
                validation=validation,
            )
        ]

        engine = _make_engine(dolos_config, sample_profile, client, templates)
        artifacts = await engine.generate()

        # Should have called generate twice (first attempt failed validation)
        assert client.generate.call_count == 2
        assert len(artifacts) == 1
        assert "placeholder" not in artifacts[0].content


# ---------------------------------------------------------------------------
# Honeytoken marking
# ---------------------------------------------------------------------------


class TestHoneytokenMarking:
    @pytest.mark.asyncio
    async def test_honeytoken_templates_produce_honeytoken_artifacts(
        self, dolos_config: DolosConfig, sample_profile: DecoyProfile, mock_model_client
    ):
        """Templates marked as honeytokens produce artifacts with is_honeytoken=True."""
        templates = [
            _template(
                "aws_key",
                content_type="credential",
                output_path="home/deploy/.aws/credentials",
                honeytoken=True,
                honeytoken_type="aws_key",
            ),
        ]

        engine = _make_engine(dolos_config, sample_profile, mock_model_client, templates)
        artifacts = await engine.generate()

        assert len(artifacts) == 1
        assert artifacts[0].is_honeytoken is True
        assert artifacts[0].honeytoken_type == "aws_key"

    @pytest.mark.asyncio
    async def test_non_honeytoken_templates_produce_normal_artifacts(
        self, dolos_config: DolosConfig, sample_profile: DecoyProfile, mock_model_client
    ):
        """Non-honeytoken templates produce artifacts with is_honeytoken=False."""
        templates = [_template("bash_history")]

        engine = _make_engine(dolos_config, sample_profile, mock_model_client, templates)
        artifacts = await engine.generate()

        assert len(artifacts) == 1
        assert artifacts[0].is_honeytoken is False


# ---------------------------------------------------------------------------
# Consistency check
# ---------------------------------------------------------------------------


class TestConsistencyCheck:
    @pytest.mark.asyncio
    async def test_runs_consistency_check_after_generation(
        self, dolos_config: DolosConfig, sample_profile: DecoyProfile, mock_model_client
    ):
        """The engine runs the consistency checker after all artifacts are generated."""
        templates = [
            _template("bash_history"),
            _template("ssh_config", output_path="home/deploy/.ssh/config"),
        ]

        engine = _make_engine(dolos_config, sample_profile, mock_model_client, templates)

        # Patch the ConsistencyChecker instance on the engine
        mock_checker = MagicMock()
        mock_checker.build_reference_graph.return_value = MagicMock()
        mock_checker.check.return_value = MagicMock(consistent=True, errors=[], warnings=[])
        engine._consistency = mock_checker

        artifacts = await engine.generate()

        # Consistency checker should have been called
        mock_checker.build_reference_graph.assert_called_once()
        mock_checker.check.assert_called_once()
        # Two artifacts should have been generated
        assert len(artifacts) == 2


# ---------------------------------------------------------------------------
# Empty template list
# ---------------------------------------------------------------------------


class TestEmptyTemplates:
    @pytest.mark.asyncio
    async def test_zero_templates_generates_empty_list(
        self, dolos_config: DolosConfig, sample_profile: DecoyProfile, mock_model_client
    ):
        """set_templates([]) then generate() returns empty list when no templates loaded."""
        engine = _make_engine(dolos_config, sample_profile, mock_model_client, [])
        # Prevent generate() from auto-loading builtin templates
        engine.load_templates = MagicMock(return_value=[])
        artifacts = await engine.generate()
        assert artifacts == []


# ---------------------------------------------------------------------------
# Model timeout and connection error handling
# ---------------------------------------------------------------------------


class TestModelErrorHandling:
    @pytest.mark.asyncio
    async def test_timeout_error_skips_artifact(self, dolos_config: DolosConfig, sample_profile: DecoyProfile):
        """Mock client raises TimeoutError; verify artifact is skipped, not crashed."""
        import httpx

        client = AsyncMock()
        client.generate = AsyncMock(side_effect=httpx.TimeoutException("timed out"))
        client.close = AsyncMock()

        templates = [_template("bash_history")]
        engine = _make_engine(dolos_config, sample_profile, client, templates)
        artifacts = await engine.generate()

        # Artifact should be skipped
        assert len(artifacts) == 0

    @pytest.mark.asyncio
    async def test_connection_error_skips_artifact(self, dolos_config: DolosConfig, sample_profile: DecoyProfile):
        """Mock client raises ConnectionError; verify graceful skip."""
        client = AsyncMock()
        client.generate = AsyncMock(side_effect=ConnectionError("refused"))
        client.close = AsyncMock()

        templates = [_template("bash_history")]
        engine = _make_engine(dolos_config, sample_profile, client, templates)
        artifacts = await engine.generate()

        assert len(artifacts) == 0


# ---------------------------------------------------------------------------
# Retry appends errors to prompt
# ---------------------------------------------------------------------------


class TestRetryErrorFeedback:
    @pytest.mark.asyncio
    async def test_retry_appends_errors_to_prompt(self, dolos_config: DolosConfig, sample_profile: DecoyProfile):
        """On retry, the user_prompt should contain the validation error message."""
        bad_content = "placeholder_value = true\nconfig = placeholder\n"
        good_content = "real_value = true\nconfig = production\n"

        client = AsyncMock()
        client.generate = AsyncMock(side_effect=[bad_content, good_content])
        client.close = AsyncMock()

        validation = ValidationRules(must_not_contain=["placeholder"])
        templates = [_template("config_file", validation=validation)]

        engine = _make_engine(dolos_config, sample_profile, client, templates)
        await engine.generate()

        # Second call should have error feedback in the prompt
        assert client.generate.call_count == 2
        second_call_kwargs = client.generate.call_args_list[1]
        # The user_prompt (second positional or keyword) should contain "placeholder"
        user_prompt_arg = second_call_kwargs.kwargs.get(
            "user_prompt", second_call_kwargs.args[1] if len(second_call_kwargs.args) > 1 else ""
        )
        assert "placeholder" in user_prompt_arg.lower()
        assert "validation" in user_prompt_arg.lower() or "Previous attempt" in user_prompt_arg


# ---------------------------------------------------------------------------
# Write artifacts: nested directories and permission errors
# ---------------------------------------------------------------------------


class TestWriteArtifacts:
    @pytest.mark.asyncio
    async def test_write_creates_nested_directories(self, tmp_path):
        """Artifact path 'home/deploy/.ssh/config' creates all parent dirs."""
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
            path="home/deploy/.ssh/config",
            content="Host prod-db-01\n  HostName 10.0.4.12\n",
            content_type="filesystem",
        )

        written = await engine.write_artifacts([artifact])
        assert len(written) == 1
        assert (output_dir / "home" / "deploy" / ".ssh" / "config").exists()

    @pytest.mark.asyncio
    async def test_write_handles_permission_error(self, tmp_path):
        """Mock write_text to raise PermissionError; verify other artifacts still written."""
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        config = DolosConfig(output_dir=output_dir)
        profile = DecoyProfile(
            organization=ProfileOrg(name="X", domain="x.io", industry="tech", size="startup"),
            infrastructure=ProfileInfra(),
            network=ProfileNetwork(internal_domain="internal.x.io"),
        )
        engine = DolosEngine(config, profile)

        artifact1 = GeneratedArtifact(
            path="home/deploy/.bash_history",
            content="ls -la",
            content_type="filesystem",
        )
        artifact2 = GeneratedArtifact(
            path="home/deploy/.ssh/config",
            content="Host db\n",
            content_type="filesystem",
        )

        call_count = 0
        original_write_text = Path.write_text

        def _mock_write_text(self_path, *args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise PermissionError("Permission denied")
            return original_write_text(self_path, *args, **kwargs)

        with patch.object(Path, "write_text", _mock_write_text):
            written = await engine.write_artifacts([artifact1, artifact2])

        # One should have failed, one should succeed
        assert len(written) == 1
