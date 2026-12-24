"""
Dolos Pydantic model validation tests.

Verifies that DecoyProfile, DolosConfig, TemplateSpec, and
GeneratedArtifact enforce their constraints and produce correct
defaults.
"""

import pytest
from pydantic import ValidationError

from dolos.models import (
    DecoyProfile,
    DolosConfig,
    GeneratedArtifact,
    ProfileHost,
    ProfileInfra,
    ProfileNetwork,
    ProfileOrg,
    ProfileUser,
    TemplateSpec,
)

# ---------------------------------------------------------------------------
# DecoyProfile
# ---------------------------------------------------------------------------


class TestDecoyProfile:
    def test_valid_profile(self, sample_profile: DecoyProfile):
        """A well-formed profile round-trips through validation."""
        assert sample_profile.organization.name == "Acme Corp"
        assert sample_profile.organization.domain == "acme.io"
        assert len(sample_profile.users) == 2
        assert len(sample_profile.network.hosts) == 3
        assert sample_profile.infrastructure.cloud_provider == "aws"
        assert sample_profile.infrastructure.database == "postgresql"

    def test_missing_organization_raises(self):
        """DecoyProfile requires an organization field."""
        with pytest.raises(ValidationError) as exc_info:
            DecoyProfile(
                infrastructure=ProfileInfra(),
                network=ProfileNetwork(internal_domain="x.local"),
            )
        errors = exc_info.value.errors()
        field_names = [e["loc"][0] for e in errors]
        assert "organization" in field_names

    def test_missing_network_raises(self):
        """DecoyProfile requires a network field."""
        with pytest.raises(ValidationError) as exc_info:
            DecoyProfile(
                organization=ProfileOrg(name="X", domain="x.io", industry="tech", size="startup"),
                infrastructure=ProfileInfra(),
            )
        errors = exc_info.value.errors()
        field_names = [e["loc"][0] for e in errors]
        assert "network" in field_names

    def test_users_default_to_empty(self):
        """Users list defaults to empty when not provided."""
        profile = DecoyProfile(
            organization=ProfileOrg(name="X", domain="x.io", industry="tech", size="startup"),
            infrastructure=ProfileInfra(),
            network=ProfileNetwork(internal_domain="x.local"),
        )
        assert profile.users == []

    def test_content_directives_default_to_empty(self):
        """Content directives default to empty list."""
        profile = DecoyProfile(
            organization=ProfileOrg(name="X", domain="x.io", industry="tech", size="startup"),
            infrastructure=ProfileInfra(),
            network=ProfileNetwork(internal_domain="x.local"),
        )
        assert profile.content_directives == []

    def test_profile_host_requires_all_fields(self):
        """ProfileHost needs name, role, and ip."""
        with pytest.raises(ValidationError):
            ProfileHost(name="db-01", role="postgresql")  # missing ip

    def test_profile_user_optional_full_name(self):
        """ProfileUser.full_name is optional and defaults to None."""
        user = ProfileUser(username="bot", role="service-account")
        assert user.full_name is None
        assert user.sudo is False


# ---------------------------------------------------------------------------
# DolosConfig
# ---------------------------------------------------------------------------


class TestDolosConfig:
    def test_sensible_defaults(self):
        """DolosConfig provides working defaults for all optional fields."""
        cfg = DolosConfig()
        assert cfg.endpoint == "http://localhost:11434"
        assert cfg.model == "llama3.1:8b"
        assert cfg.seed is None
        assert cfg.max_retries == 3
        assert cfg.timeout == 120.0

    def test_max_retries_lower_bound(self):
        """max_retries must be at least 1."""
        with pytest.raises(ValidationError):
            DolosConfig(max_retries=0)

    def test_max_retries_upper_bound(self):
        """max_retries must not exceed 10."""
        with pytest.raises(ValidationError):
            DolosConfig(max_retries=11)

    def test_timeout_must_be_positive(self):
        """timeout must be greater than zero."""
        with pytest.raises(ValidationError):
            DolosConfig(timeout=0)

    def test_custom_values(self, dolos_config: DolosConfig):
        """Fixture-provided config uses overridden values."""
        assert dolos_config.model == "dolphin-mistral"
        assert dolos_config.seed == 42
        assert dolos_config.timeout == 5.0


# ---------------------------------------------------------------------------
# TemplateSpec
# ---------------------------------------------------------------------------


class TestTemplateSpec:
    def test_valid_template(self):
        """A valid TemplateSpec with all required fields passes validation."""
        spec = TemplateSpec(
            name="bash_history",
            description="Generate realistic shell history",
            content_type="filesystem",
            output_path="home/{{ user.username }}/.bash_history",
            system_prompt="You are generating a .bash_history file.",
            user_prompt="Generate a .bash_history for a SRE.",
        )
        assert spec.name == "bash_history"
        assert spec.honeytoken is False
        assert spec.honeytoken_type == ""

    def test_honeytoken_template(self):
        """Templates marked as honeytokens carry the flag and type."""
        spec = TemplateSpec(
            name="aws_key",
            description="Generate AWS credentials",
            content_type="credential",
            output_path="home/{{ user.username }}/.aws/credentials",
            honeytoken=True,
            honeytoken_type="aws_key",
            system_prompt="Generate AWS credentials.",
            user_prompt="Generate a fake AWS credentials file.",
        )
        assert spec.honeytoken is True
        assert spec.honeytoken_type == "aws_key"

    def test_missing_name_raises(self):
        """TemplateSpec requires a name."""
        with pytest.raises(ValidationError):
            TemplateSpec(
                description="x",
                content_type="filesystem",
                output_path="x",
                system_prompt="x",
                user_prompt="x",
            )

    def test_validation_rules_defaults(self):
        """ValidationRules on a TemplateSpec default to permissive values."""
        spec = TemplateSpec(
            name="test",
            description="test",
            content_type="filesystem",
            output_path="test",
            system_prompt="test",
            user_prompt="test",
        )
        assert spec.validation.min_lines is None
        assert spec.validation.max_lines is None
        assert spec.validation.must_not_contain == []
        assert spec.validation.should_contain_any == []
        assert spec.validation.format_check == ""


# ---------------------------------------------------------------------------
# GeneratedArtifact
# ---------------------------------------------------------------------------


class TestGeneratedArtifact:
    def test_basic_creation(self):
        """GeneratedArtifact can be created with minimal fields."""
        artifact = GeneratedArtifact(
            path="/home/deploy/.bash_history",
            content="ls -la\nwhoami\n",
            content_type="filesystem",
        )
        assert artifact.path == "/home/deploy/.bash_history"
        assert artifact.is_honeytoken is False
        assert artifact.validation_passed is True

    def test_honeytoken_artifact(self):
        """GeneratedArtifact for a honeytoken carries metadata."""
        artifact = GeneratedArtifact(
            path="/home/deploy/.aws/credentials",
            content="[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
            content_type="credential",
            is_honeytoken=True,
            honeytoken_type="aws_key",
        )
        assert artifact.is_honeytoken is True
        assert artifact.honeytoken_type == "aws_key"

    def test_validation_failed_artifact(self):
        """An artifact can record that it failed validation."""
        artifact = GeneratedArtifact(
            path="/tmp/broken.json",
            content="{invalid",
            content_type="filesystem",
            validation_passed=False,
        )
        assert artifact.validation_passed is False


# ---------------------------------------------------------------------------
# Additional model validation tests
# ---------------------------------------------------------------------------


class TestProfileUserValidation:
    def test_empty_username_rejected(self):
        """ProfileUser(username='', role='sre') raises ValidationError."""
        with pytest.raises(ValidationError):
            ProfileUser(username="", role="sre")


class TestProfileNetworkDuplicates:
    def test_duplicate_hostnames_rejected(self):
        """ProfileNetwork with two hosts named 'prod-db-01' raises ValidationError."""
        with pytest.raises(ValidationError, match="Duplicate host names"):
            ProfileNetwork(
                internal_domain="internal.test.io",
                hosts=[
                    ProfileHost(name="prod-db-01", role="postgresql", ip="10.0.0.1"),
                    ProfileHost(name="prod-db-01", role="postgresql", ip="10.0.0.2"),
                ],
            )


class TestProfileHostValid:
    def test_valid_hostname_patterns(self):
        """Standard hostname patterns work."""
        host = ProfileHost(name="prod-db-01", role="postgresql", ip="10.0.4.12")
        assert host.name == "prod-db-01"
        assert host.ip == "10.0.4.12"

        host2 = ProfileHost(name="ci-runner-01", role="ci-cd", ip="10.0.1.30")
        assert host2.name == "ci-runner-01"


class TestDecoyProfileUsersDefault:
    def test_empty_users_list_allowed(self):
        """DecoyProfile with empty users list is allowed (defaults to [])."""
        profile = DecoyProfile(
            organization=ProfileOrg(name="X", domain="x.io", industry="tech", size="startup"),
            infrastructure=ProfileInfra(),
            network=ProfileNetwork(internal_domain="x.local"),
        )
        assert profile.users == []


class TestTemplateSpecHoneytokenBehavior:
    def test_honeytoken_false_with_honeytoken_type(self):
        """honeytoken=False but honeytoken_type='aws_key' - type is stored regardless."""
        spec = TemplateSpec(
            name="test",
            description="test",
            content_type="credential",
            output_path="test",
            honeytoken=False,
            honeytoken_type="aws_key",
            system_prompt="test",
            user_prompt="test",
        )
        assert spec.honeytoken is False
        assert spec.honeytoken_type == "aws_key"
