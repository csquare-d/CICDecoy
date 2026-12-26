import base64
import sys
from pathlib import Path

_K8S_DECOY_DIR = Path(__file__).resolve().parents[2] / "k8s-decoy"
if str(_K8S_DECOY_DIR) not in sys.path:
    sys.path.insert(0, str(_K8S_DECOY_DIR))

from fake_cluster import (
    get_clusterrolebindings,
    get_clusterroles,
    get_configmap_detail,
    get_configmaps,
    get_deployments,
    get_namespaces,
    get_nodes,
    get_pods,
    get_secret_detail,
    get_secrets,
    get_services,
    uid_for,
)


class TestNamespaces:
    def test_namespaces_include_expected(self):
        ns = get_namespaces()
        assert "default" in ns
        assert "kube-system" in ns
        assert "production" in ns
        assert "staging" in ns
        assert "monitoring" in ns

    def test_namespaces_count(self):
        assert len(get_namespaces()) == 5


class TestPods:
    def test_production_pods_exist(self):
        pods = get_pods("production")
        assert len(pods) == 3
        names = [p["name"] for p in pods]
        assert "api-server-7b9f4c-abc12" in names

    def test_nonexistent_namespace_returns_empty(self):
        pods = get_pods("nonexistent")
        assert pods == []

    def test_pod_has_required_fields(self):
        pods = get_pods("production")
        for pod in pods:
            assert "name" in pod
            assert "status" in pod
            assert "image" in pod


class TestSecrets:
    def test_production_secrets_exist(self):
        secrets = get_secrets("production")
        assert len(secrets) >= 3
        names = [s["name"] for s in secrets]
        assert "api-database-url" in names
        assert "stripe-api-key" in names

    def test_secret_detail_returns_data(self):
        detail = get_secret_detail("production", "api-database-url")
        assert detail is not None
        assert "DB_PASSWORD" in detail
        assert "DB_HOST" in detail

    def test_secret_values_are_base64_honeytokens(self):
        detail = get_secret_detail("production", "api-database-url")
        for _key, value in detail.items():
            decoded = base64.b64decode(value).decode()
            assert decoded.startswith("CICDECOY-HONEY-")

    def test_secret_detail_nonexistent_returns_none(self):
        detail = get_secret_detail("production", "does-not-exist")
        assert detail is None


class TestConfigMaps:
    def test_production_configmaps_exist(self):
        cms = get_configmaps("production")
        assert len(cms) >= 2
        names = [cm["name"] for cm in cms]
        assert "api-config" in names

    def test_configmap_detail(self):
        cm = get_configmap_detail("production", "api-config")
        assert cm is not None
        assert "DATABASE_HOST" in cm["data"]

    def test_configmap_detail_not_found(self):
        cm = get_configmap_detail("production", "nope")
        assert cm is None


class TestServices:
    def test_production_services(self):
        svcs = get_services("production")
        assert len(svcs) >= 2
        names = [s["name"] for s in svcs]
        assert "api-server" in names

    def test_service_has_cluster_ip(self):
        svcs = get_services("production")
        for svc in svcs:
            assert "cluster_ip" in svc
            assert "type" in svc


class TestNodes:
    def test_nodes_exist(self):
        nodes = get_nodes()
        assert len(nodes) >= 3

    def test_node_has_required_fields(self):
        for node in get_nodes():
            assert "name" in node
            assert "status" in node
            assert "version" in node
            assert "internal_ip" in node


class TestDeployments:
    def test_production_deployments(self):
        deps = get_deployments("production")
        assert len(deps) >= 2
        names = [d["name"] for d in deps]
        assert "api-server" in names


class TestRBAC:
    def test_clusterroles_exist(self):
        roles = get_clusterroles()
        assert len(roles) >= 4
        names = [r["name"] for r in roles]
        assert "cluster-admin" in names

    def test_clusterrolebindings_exist(self):
        bindings = get_clusterrolebindings()
        assert len(bindings) >= 2


class TestUIDGeneration:
    def test_uid_deterministic(self):
        a = uid_for("Pod", "test-pod", "default")
        b = uid_for("Pod", "test-pod", "default")
        assert a == b

    def test_uid_different_for_different_resources(self):
        a = uid_for("Pod", "test-pod", "default")
        b = uid_for("Secret", "test-pod", "default")
        assert a != b
