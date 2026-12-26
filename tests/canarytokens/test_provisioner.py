import sys
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))

from lib.canarytokens.factory import CanaryToken, CanarytokensFactory
from lib.canarytokens.provisioner import ProvisionedToken, TokenProvisioner


@pytest.fixture
def mock_factory():
    factory = AsyncMock(spec=CanarytokensFactory)
    return factory


@pytest.fixture
def provisioner(mock_factory):
    return TokenProvisioner(factory=mock_factory)


class TestTokenProvisioner:
    async def test_provision_single_token(self, provisioner, mock_factory):
        mock_factory.create_token.return_value = CanaryToken(
            token_id="tok-prov-001",
            token_type="aws_keys",
            memo="ssh-bastion-01:home/deploy/.aws/credentials",
            token_url="",
            token_value="AKIAIOSFODNN7EXAMPLE",
            created_at="2026-01-15T10:00:00Z",
            triggered=False,
        )

        honeytokens = [
            {
                "path": "home/deploy/.aws/credentials",
                "tokenType": "aws_credentials",
                "content": "[default]\naws_access_key_id = PLACEHOLDER\n",
                "externalMonitor": "canarytokens",
            }
        ]

        result = await provisioner.provision("ssh-bastion-01", honeytokens)

        assert len(result) == 1
        pt = result[0]
        assert isinstance(pt, ProvisionedToken)
        assert pt.path == "home/deploy/.aws/credentials"
        assert pt.token.token_id == "tok-prov-001"
        assert pt.replaced_content == "AKIAIOSFODNN7EXAMPLE"

        mock_factory.create_token.assert_called_once_with(
            token_type="aws_keys",
            memo="ssh-bastion-01:home/deploy/.aws/credentials",
        )

    async def test_skip_non_canarytokens_monitor(self, provisioner, mock_factory):
        honeytokens = [
            {
                "path": "/home/user/.ssh/id_rsa",
                "content": "ssh-key-content",
                "externalMonitor": "aws-cloudtrail",
            },
            {
                "path": "/home/user/.env",
                "content": "API_KEY=placeholder",
            },
        ]

        result = await provisioner.provision("test-decoy", honeytokens)

        assert len(result) == 0
        mock_factory.create_token.assert_not_called()

    async def test_provision_multiple_tokens(self, provisioner, mock_factory):
        tokens = [
            CanaryToken(
                token_id="tok-1",
                token_type="aws_keys",
                memo="decoy:path1",
                token_value="AKIA-TOKEN-1",
            ),
            CanaryToken(
                token_id="tok-2",
                token_type="web_bug",
                memo="decoy:path2",
                token_url="https://canary.example.com/tok2",
                token_value="",
            ),
        ]
        mock_factory.create_token.side_effect = tokens

        honeytokens = [
            {
                "path": "home/.aws/credentials",
                "tokenType": "aws_credentials",
                "content": "placeholder-1",
                "externalMonitor": "canarytokens",
            },
            {
                "path": "home/.env",
                "tokenType": "api_key",
                "content": "placeholder-2",
                "externalMonitor": "canarytokens",
            },
        ]

        result = await provisioner.provision("multi-decoy", honeytokens)

        assert len(result) == 2
        assert result[0].token.token_id == "tok-1"
        assert result[0].replaced_content == "AKIA-TOKEN-1"
        assert result[1].token.token_id == "tok-2"
        assert result[1].replaced_content == "placeholder-2"

    async def test_provision_handles_factory_error(self, provisioner, mock_factory):
        mock_factory.create_token.side_effect = Exception("API error")

        honeytokens = [
            {
                "path": "home/.aws/credentials",
                "tokenType": "aws_keys",
                "content": "placeholder",
                "externalMonitor": "canarytokens",
            }
        ]

        result = await provisioner.provision("failing-decoy", honeytokens)

        assert len(result) == 0

    async def test_deprovision(self, provisioner, mock_factory):
        mock_factory.delete_token = AsyncMock()

        await provisioner.deprovision(["tok-1", "tok-2", "tok-3"])

        assert mock_factory.delete_token.call_count == 3
        mock_factory.delete_token.assert_any_call("tok-1")
        mock_factory.delete_token.assert_any_call("tok-2")
        mock_factory.delete_token.assert_any_call("tok-3")

    async def test_deprovision_handles_errors(self, provisioner, mock_factory):
        mock_factory.delete_token = AsyncMock(side_effect=[None, Exception("not found"), None])

        await provisioner.deprovision(["tok-1", "tok-2", "tok-3"])

        assert mock_factory.delete_token.call_count == 3

    async def test_token_type_mapping(self, provisioner, mock_factory):
        mock_factory.create_token.return_value = CanaryToken(
            token_id="tok-kube",
            token_type="kubeconfig",
            memo="decoy:home/.kube/config",
            token_value="kubeconfig-content",
        )

        honeytokens = [
            {
                "path": "home/.kube/config",
                "tokenType": "kubeconfig",
                "content": "placeholder",
                "externalMonitor": "canarytokens",
            }
        ]

        result = await provisioner.provision("kube-decoy", honeytokens)

        assert len(result) == 1
        mock_factory.create_token.assert_called_once_with(
            token_type="kubeconfig",
            memo="kube-decoy:home/.kube/config",
        )

    async def test_default_token_type(self, provisioner, mock_factory):
        mock_factory.create_token.return_value = CanaryToken(
            token_id="tok-default",
            token_type="web_bug",
            memo="decoy:path",
            token_value="",
        )

        honeytokens = [
            {
                "path": "some/unknown/path",
                "content": "data",
                "externalMonitor": "canarytokens",
            }
        ]

        result = await provisioner.provision("test-decoy", honeytokens)

        assert len(result) == 1
        mock_factory.create_token.assert_called_once_with(
            token_type="web_bug",
            memo="test-decoy:some/unknown/path",
        )

    async def test_empty_honeytokens_list(self, provisioner, mock_factory):
        result = await provisioner.provision("empty-decoy", [])

        assert len(result) == 0
        mock_factory.create_token.assert_not_called()
