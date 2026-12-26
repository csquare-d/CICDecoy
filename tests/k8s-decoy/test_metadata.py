import pytest


class TestAWSIMDS:
    @pytest.mark.asyncio
    async def test_imds_root(self, client):
        resp = await client.get("/latest/meta-data/")
        assert resp.status_code == 200
        text = resp.text
        assert "ami-id" in text
        assert "iam/" in text
        assert "instance-id" in text

    @pytest.mark.asyncio
    async def test_imds_iam_credentials(self, client):
        resp = await client.get("/latest/meta-data/iam/security-credentials/")
        assert resp.status_code == 200
        body = resp.json()
        assert body["Code"] == "Success"
        assert "AccessKeyId" in body
        assert "SecretAccessKey" in body
        assert "Token" in body
        assert body["AccessKeyId"].startswith("AKIA")

    @pytest.mark.asyncio
    async def test_imds_iam_emits_critical(self, client, app):
        await client.get("/latest/meta-data/iam/security-credentials/")
        emit_calls = app.state.emitter.emit.call_args_list
        cmd_calls = [c for c in emit_calls if c.args[0] == "command.exec"]
        assert len(cmd_calls) >= 1


class TestGCPMetadata:
    @pytest.mark.asyncio
    async def test_gcp_metadata_root(self, client):
        resp = await client.get("/computeMetadata/v1/")
        assert resp.status_code == 200
        body = resp.json()
        assert "instance" in body
        assert "project" in body
        assert "id" in body["instance"]
        assert "zone" in body["instance"]
        assert "projectId" in body["project"]

    @pytest.mark.asyncio
    async def test_gcp_metadata_emits_event(self, client, app):
        await client.get("/computeMetadata/v1/")
        emit_calls = app.state.emitter.emit.call_args_list
        cmd_calls = [c for c in emit_calls if c.args[0] == "command.exec"]
        assert len(cmd_calls) >= 1
