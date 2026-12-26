"""
Local conftest for Dolos tests.

Shared fixtures for the content generation engine test suite: sample
profiles, mock model client, and default configuration objects.
"""

import sys
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

# Ensure the dolos package is importable when pytest runs from tests/.
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from dolos.models import (  # noqa: E402
    DecoyProfile,
    DolosConfig,
    ProfileHost,
    ProfileInfra,
    ProfileNetwork,
    ProfileOrg,
    ProfileUser,
)

# ---------------------------------------------------------------------------
# Canned model responses -- realistic content that a local LLM would produce
# ---------------------------------------------------------------------------

CANNED_BASH_HISTORY = """\
cd /opt/deploy
git pull origin main
docker compose up -d
kubectl get pods -n production
ssh deploy-bot@prod-db-01.internal.acme.io
psql -h prod-db-01 -U deploy -d acme_prod -c "SELECT count(*) FROM users;"
aws s3 ls s3://acme-backups/
export DATABASE_URL=postgresql://deploy:tK9v2m@prod-db-01:5432/acme_prod
docker logs api-gateway --tail 100
kubectl rollout status deployment/api-gateway -n production
curl -s http://prod-api-01:8080/healthz
git log --oneline -5
terraform plan -var-file=prod.tfvars
cat /etc/hosts
ping -c 3 prod-api-01
ls -la ~/.aws/
grep ERROR /var/log/app/api-gateway.log | tail -20
htop
df -h
uptime"""

CANNED_AWS_CREDENTIALS = """\
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
region = us-east-1

[staging]
aws_access_key_id = AKIAI44QH8DHBEXAMPLE
aws_secret_access_key = je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY
region = us-west-2"""

CANNED_SSH_CONFIG = """\
Host prod-db-01
    HostName 10.0.4.12
    User deploy-bot
    IdentityFile ~/.ssh/id_ed25519_deploy
    Port 22

Host prod-api-01
    HostName 10.0.2.8
    User deploy-bot
    IdentityFile ~/.ssh/id_ed25519_deploy
    Port 22

Host ci-runner-01
    HostName 10.0.1.30
    User ci
    IdentityFile ~/.ssh/id_ed25519_ci
    Port 22"""

CANNED_ENV_FILE = """\
DATABASE_URL=postgresql://deploy:tK9v2m@prod-db-01:5432/acme_prod
REDIS_URL=redis://prod-cache-01:6379/0
AWS_DEFAULT_REGION=us-east-1
STRIPE_SECRET_KEY=sk_test_FAKE000000000000000000KEY
LOG_LEVEL=info"""

# Map of template name -> canned response text
CANNED_RESPONSES: dict[str, str] = {
    "bash_history": CANNED_BASH_HISTORY,
    "aws_credentials": CANNED_AWS_CREDENTIALS,
    "ssh_config": CANNED_SSH_CONFIG,
    "env_file": CANNED_ENV_FILE,
}


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_profile() -> DecoyProfile:
    """A realistic DecoyProfile for Acme Corp with 2 users, 3 hosts, AWS + PostgreSQL."""
    return DecoyProfile(
        organization=ProfileOrg(
            name="Acme Corp",
            domain="acme.io",
            industry="fintech",
            size="startup",
        ),
        infrastructure=ProfileInfra(
            cloud_provider="aws",
            region="us-east-1",
            kubernetes=True,
            ci_cd="github-actions",
            primary_language="python",
            database="postgresql",
        ),
        users=[
            ProfileUser(username="deploy-bot", role="service-account", sudo=False),
            ProfileUser(username="jchen", role="sre", sudo=True, full_name="Jamie Chen"),
        ],
        network=ProfileNetwork(
            internal_domain="internal.acme.io",
            hosts=[
                ProfileHost(name="prod-db-01", role="postgresql", ip="10.0.4.12"),
                ProfileHost(name="prod-api-01", role="application", ip="10.0.2.8"),
                ProfileHost(name="ci-runner-01", role="ci-cd", ip="10.0.1.30"),
            ],
        ),
        content_directives=[
            "Company processes payments via Stripe Connect",
            "Uses Datadog for observability",
        ],
    )


@pytest.fixture
def dolos_config(tmp_path: Path) -> DolosConfig:
    """DolosConfig with test-friendly defaults (fast timeout, tmp output dir)."""
    return DolosConfig(
        endpoint="http://localhost:11434",
        model="dolphin-mistral",
        seed=42,
        output_dir=tmp_path / "dolos_output",
        max_retries=3,
        timeout=5.0,
    )


@pytest.fixture
def mock_model_client() -> AsyncMock:
    """Mock of ModelClient.generate that returns canned responses.

    The mock inspects the user_prompt keyword argument to pick a canned
    response. If no match is found, returns the bash_history fallback.
    """
    client = AsyncMock()

    async def _generate(system_prompt: str, user_prompt: str, temperature: float = 0.7, content_type: str = "") -> str:
        prompt_lower = user_prompt.lower()
        if "aws" in prompt_lower and "credential" in prompt_lower:
            return CANNED_AWS_CREDENTIALS
        if "ssh" in prompt_lower and "config" in prompt_lower:
            return CANNED_SSH_CONFIG
        if ".env" in prompt_lower or "env_file" in prompt_lower or "environment" in prompt_lower:
            return CANNED_ENV_FILE
        # Default fallback
        return CANNED_BASH_HISTORY

    client.generate = AsyncMock(side_effect=_generate)
    client.close = AsyncMock()
    return client
