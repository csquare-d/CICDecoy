# CI/CDecoy -- Dolos Data Models
# dolos/models.py
#
# Pydantic v2 models for the Dolos content generation pipeline.
# Covers configuration, decoy profiles, template specifications,
# and generated artifact metadata.

from pathlib import Path

from pydantic import BaseModel, Field, model_validator


class BackendConfig(BaseModel):
    type: str = Field(default="ollama", description="Backend type: ollama, abliterated, openai, anthropic, custom")
    endpoint: str = Field(default="http://localhost:11434", description="API base URL for this backend")
    model: str = Field(default="dolphin-mistral", description="Model name for this backend")
    api_key: str = Field(default="", description="API key (empty for local backends)")

    @model_validator(mode="after")
    def _validate_backend_type(self) -> "BackendConfig":
        allowed = {"ollama", "abliterated", "openai", "anthropic", "custom"}
        if self.type not in allowed:
            raise ValueError(f"Backend type must be one of {sorted(allowed)}, got '{self.type}'")
        return self


class DolosConfig(BaseModel):
    endpoint: str = Field(default="http://localhost:11434", description="OpenAI-compatible API base URL")
    model: str = Field(default="llama3.1:8b", description="Model name to use for generation")
    seed: int | None = Field(default=None, description="Random seed for reproducible generation")
    output_dir: Path = Field(default=Path("output"), description="Directory to write generated artifacts")
    max_retries: int = Field(default=3, ge=1, le=10, description="Max retries per artifact on validation failure")
    timeout: float = Field(default=120.0, gt=0, description="HTTP request timeout in seconds")
    backends: list[BackendConfig] = Field(default_factory=lambda: [BackendConfig()])
    fallback_strategy: str = Field(default="cascade", description="cascade or content-type")


class ProfileOrg(BaseModel):
    """Organization details for a decoy profile."""

    name: str
    domain: str
    industry: str
    size: str = Field(description="e.g. 'startup', 'mid-market', 'enterprise'")


class ProfileInfra(BaseModel):
    """Infrastructure details describing the target environment."""

    cloud_provider: str = "aws"
    region: str = "us-east-1"
    kubernetes: bool = True
    ci_cd: str = "github-actions"
    primary_language: str = "python"
    database: str = "postgresql"


class ProfileUser(BaseModel):
    """A user account that should exist on the decoy host."""

    username: str = Field(min_length=1)
    role: str
    sudo: bool = False
    full_name: str | None = None


class ProfileHost(BaseModel):
    """A host in the decoy network."""

    name: str
    role: str
    ip: str


class ProfileNetwork(BaseModel):
    """Network topology for cross-artifact consistency."""

    internal_domain: str
    hosts: list[ProfileHost] = Field(default_factory=list)

    @model_validator(mode="after")
    def _reject_duplicate_hostnames(self) -> "ProfileNetwork":
        names = [h.name for h in self.hosts]
        seen: set[str] = set()
        duplicates: set[str] = set()
        for name in names:
            if name in seen:
                duplicates.add(name)
            seen.add(name)
        if duplicates:
            raise ValueError(f"Duplicate host names in network: {sorted(duplicates)}")
        return self


class DecoyProfile(BaseModel):
    """
    Complete decoy profile defining an organization, its infrastructure,
    users, network topology, and content generation directives.
    """

    organization: ProfileOrg
    infrastructure: ProfileInfra
    users: list[ProfileUser] = Field(default_factory=list)
    network: ProfileNetwork
    content_directives: list[str] = Field(
        default_factory=list,
        description="High-level instructions guiding content generation style and focus",
    )


class ValidationRules(BaseModel):
    """Rules for validating generated artifact content."""

    min_lines: int | None = Field(default=None, ge=0)
    max_lines: int | None = Field(default=None, ge=1)
    must_not_contain: list[str] = Field(default_factory=list)
    should_contain_any: list[str] = Field(default_factory=list)
    format_check: str = Field(
        default="", description="Optional format validator: aws_key, ssh_private_key, json, yaml, sql"
    )


class TemplateSpec(BaseModel):
    """
    Specification for a single content artifact to generate.
    Prompts support Jinja2 template variables from the profile context.
    """

    name: str
    description: str
    content_type: str = Field(description="e.g. 'filesystem', 'credential', 'document'")
    output_path: str = Field(description="Output path, supports Jinja2 vars like {{ user.username }}")
    honeytoken: bool = Field(default=False, description="Whether this artifact is a honeytoken")
    honeytoken_type: str = Field(
        default="", description="e.g. 'aws_key', 'ssh_key', 'kubeconfig', 'api_token', 'database_dsn'"
    )
    system_prompt: str
    user_prompt: str
    validation: ValidationRules = Field(default_factory=ValidationRules)


class GeneratedArtifact(BaseModel):
    """A single generated content artifact with metadata."""

    path: str
    content: str
    content_type: str
    is_honeytoken: bool = False
    honeytoken_type: str | None = None
    validation_passed: bool = True
