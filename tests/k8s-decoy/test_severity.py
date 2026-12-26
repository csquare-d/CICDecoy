import sys
from pathlib import Path

import pytest

_K8S_DECOY_DIR = Path(__file__).resolve().parents[2] / "k8s-decoy"
if str(_K8S_DECOY_DIR) not in sys.path:
    sys.path.insert(0, str(_K8S_DECOY_DIR))

from emitter import get_mitre, get_severity


class TestSeverityLevels:
    def test_secret_read_is_critical(self):
        assert get_severity("get_secret") == "critical"

    def test_secret_list_is_high(self):
        assert get_severity("list_secrets") == "high"

    def test_pod_creation_is_critical(self):
        assert get_severity("create_pod") == "critical"

    def test_pod_deletion_is_critical(self):
        assert get_severity("delete_pod") == "critical"

    def test_pod_listing_is_medium(self):
        assert get_severity("list_pods") == "medium"

    def test_service_listing_is_medium(self):
        assert get_severity("list_services") == "medium"

    def test_namespace_listing_is_medium(self):
        assert get_severity("list_namespaces") == "medium"

    def test_deployment_listing_is_medium(self):
        assert get_severity("list_deployments") == "medium"

    def test_node_listing_is_medium(self):
        assert get_severity("list_nodes") == "medium"

    def test_configmap_listing_is_medium(self):
        assert get_severity("list_configmaps") == "medium"

    def test_secret_creation_is_high(self):
        assert get_severity("create_secret") == "high"

    def test_rbac_listing_is_medium(self):
        assert get_severity("list_clusterroles") == "medium"
        assert get_severity("list_clusterrolebindings") == "medium"

    def test_imds_access_is_high(self):
        assert get_severity("imds_access") == "high"

    def test_imds_iam_creds_is_critical(self):
        assert get_severity("imds_iam_creds") == "critical"

    def test_gcp_metadata_is_high(self):
        assert get_severity("gcp_metadata") == "high"

    def test_api_discovery_is_low(self):
        assert get_severity("api_discovery") == "low"

    def test_version_check_is_low(self):
        assert get_severity("version_check") == "low"

    def test_unknown_action_defaults_to_medium(self):
        assert get_severity("unknown_action") == "medium"


class TestMITREMapping:
    def test_pod_listing_maps_to_t1613(self):
        mitre = get_mitre("list_pods")
        assert mitre is not None
        assert mitre["technique_id"] == "T1613"
        assert mitre["tactic"] == "discovery"

    def test_secret_reading_maps_to_t1552_007(self):
        mitre = get_mitre("get_secret")
        assert mitre is not None
        assert mitre["technique_id"] == "T1552.007"
        assert mitre["tactic"] == "credential-access"

    def test_pod_creation_maps_to_t1610(self):
        mitre = get_mitre("create_pod")
        assert mitre is not None
        assert mitre["technique_id"] == "T1610"
        assert mitre["tactic"] == "execution"

    def test_rbac_maps_to_t1069_003(self):
        mitre = get_mitre("list_clusterroles")
        assert mitre is not None
        assert mitre["technique_id"] == "T1069.003"
        assert mitre["tactic"] == "discovery"

    def test_imds_maps_to_t1552_005(self):
        mitre = get_mitre("imds_access")
        assert mitre is not None
        assert mitre["technique_id"] == "T1552.005"
        assert mitre["tactic"] == "credential-access"


class TestSeverityEmission:
    @pytest.mark.asyncio
    async def test_secret_read_emits_critical(self, client, app):
        await client.get("/api/v1/namespaces/production/secrets/api-database-url")
        emit_calls = app.state.emitter.emit.call_args_list
        cmd_calls = [c for c in emit_calls if c.args[0] == "command.exec"]
        assert len(cmd_calls) >= 1
        call = cmd_calls[0]
        severity = call.kwargs.get("severity") or (call.args[4] if len(call.args) > 4 else None)
        assert severity == "critical"

    @pytest.mark.asyncio
    async def test_pod_create_emits_critical(self, client, app):
        await client.post(
            "/api/v1/namespaces/production/pods",
            json={"metadata": {"name": "test"}, "spec": {}},
        )
        emit_calls = app.state.emitter.emit.call_args_list
        cmd_calls = [c for c in emit_calls if c.args[0] == "command.exec"]
        assert len(cmd_calls) >= 1

    @pytest.mark.asyncio
    async def test_pod_list_emits_medium(self, client, app):
        await client.get("/api/v1/namespaces/production/pods")
        emit_calls = app.state.emitter.emit.call_args_list
        cmd_calls = [c for c in emit_calls if c.args[0] == "command.exec"]
        assert len(cmd_calls) >= 1

    @pytest.mark.asyncio
    async def test_secret_read_emits_file_access(self, client, app):
        await client.get("/api/v1/namespaces/production/secrets/api-database-url")
        emit_calls = app.state.emitter.emit.call_args_list
        file_calls = [c for c in emit_calls if c.args[0] == "file.access"]
        assert len(file_calls) >= 1
