import pytest


class TestVersionEndpoint:
    @pytest.mark.asyncio
    async def test_version_returns_valid_structure(self, client):
        resp = await client.get("/version")
        assert resp.status_code == 200
        body = resp.json()
        assert body["major"] == "1"
        assert body["minor"] == "29"
        assert "gitVersion" in body
        assert body["gitVersion"].startswith("v")
        assert "gitCommit" in body
        assert "buildDate" in body
        assert "goVersion" in body
        assert "platform" in body


class TestHealthz:
    @pytest.mark.asyncio
    async def test_healthz_returns_ok(self, client):
        resp = await client.get("/healthz")
        assert resp.status_code == 200


class TestAPIVersions:
    @pytest.mark.asyncio
    async def test_api_returns_versions(self, client):
        resp = await client.get("/api")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "APIVersions"
        assert "v1" in body["versions"]

    @pytest.mark.asyncio
    async def test_api_v1_returns_resource_list(self, client):
        resp = await client.get("/api/v1")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "APIResourceList"
        assert body["groupVersion"] == "v1"
        resource_names = [r["name"] for r in body["resources"]]
        assert "pods" in resource_names
        assert "secrets" in resource_names
        assert "namespaces" in resource_names

    @pytest.mark.asyncio
    async def test_apis_returns_group_list(self, client):
        resp = await client.get("/apis")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "APIGroupList"
        group_names = [g["name"] for g in body["groups"]]
        assert "apps" in group_names
        assert "rbac.authorization.k8s.io" in group_names


class TestNamespaces:
    @pytest.mark.asyncio
    async def test_list_namespaces(self, client):
        resp = await client.get("/api/v1/namespaces")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "NamespaceList"
        assert body["apiVersion"] == "v1"
        names = [item["metadata"]["name"] for item in body["items"]]
        assert "default" in names
        assert "production" in names
        assert "kube-system" in names


class TestPods:
    @pytest.mark.asyncio
    async def test_list_pods_production(self, client):
        resp = await client.get("/api/v1/namespaces/production/pods")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "PodList"
        assert len(body["items"]) > 0
        pod = body["items"][0]
        assert "metadata" in pod
        assert "spec" in pod
        assert "status" in pod
        assert pod["metadata"]["namespace"] == "production"

    @pytest.mark.asyncio
    async def test_list_pods_empty_namespace(self, client):
        resp = await client.get("/api/v1/namespaces/nonexistent/pods")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "PodList"
        assert len(body["items"]) == 0


class TestSecrets:
    @pytest.mark.asyncio
    async def test_list_secrets(self, client):
        resp = await client.get("/api/v1/namespaces/production/secrets")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "SecretList"
        assert len(body["items"]) > 0
        secret = body["items"][0]
        assert "type" in secret

    @pytest.mark.asyncio
    async def test_get_secret_detail(self, client):
        resp = await client.get("/api/v1/namespaces/production/secrets/api-database-url")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "Secret"
        assert "data" in body
        assert "DB_PASSWORD" in body["data"]

    @pytest.mark.asyncio
    async def test_get_secret_not_found(self, client):
        resp = await client.get("/api/v1/namespaces/production/secrets/nonexistent")
        assert resp.status_code == 404
        body = resp.json()
        assert body["kind"] == "Status"
        assert body["status"] == "Failure"


class TestConfigMaps:
    @pytest.mark.asyncio
    async def test_list_configmaps(self, client):
        resp = await client.get("/api/v1/namespaces/production/configmaps")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "ConfigMapList"
        assert len(body["items"]) > 0

    @pytest.mark.asyncio
    async def test_get_configmap_detail(self, client):
        resp = await client.get("/api/v1/namespaces/production/configmaps/api-config")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "ConfigMap"
        assert "data" in body
        assert "DATABASE_HOST" in body["data"]

    @pytest.mark.asyncio
    async def test_get_configmap_not_found(self, client):
        resp = await client.get("/api/v1/namespaces/production/configmaps/nope")
        assert resp.status_code == 404


class TestServices:
    @pytest.mark.asyncio
    async def test_list_services(self, client):
        resp = await client.get("/api/v1/namespaces/production/services")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "ServiceList"
        assert len(body["items"]) > 0
        svc = body["items"][0]
        assert "spec" in svc
        assert "clusterIP" in svc["spec"]


class TestNodes:
    @pytest.mark.asyncio
    async def test_list_nodes(self, client):
        resp = await client.get("/api/v1/nodes")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "NodeList"
        assert len(body["items"]) >= 3
        node = body["items"][0]
        assert "status" in node
        assert "nodeInfo" in node["status"]


class TestDeployments:
    @pytest.mark.asyncio
    async def test_list_deployments(self, client):
        resp = await client.get("/apis/apps/v1/namespaces/production/deployments")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "DeploymentList"
        assert body["apiVersion"] == "apps/v1"
        assert len(body["items"]) > 0


class TestRBAC:
    @pytest.mark.asyncio
    async def test_list_clusterroles(self, client):
        resp = await client.get("/apis/rbac.authorization.k8s.io/v1/clusterroles")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "ClusterRoleList"
        names = [item["metadata"]["name"] for item in body["items"]]
        assert "cluster-admin" in names

    @pytest.mark.asyncio
    async def test_list_clusterrolebindings(self, client):
        resp = await client.get("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "ClusterRoleBindingList"
        assert len(body["items"]) > 0
        binding = body["items"][0]
        assert "roleRef" in binding
        assert "subjects" in binding


class TestMutations:
    @pytest.mark.asyncio
    async def test_create_pod(self, client):
        resp = await client.post(
            "/api/v1/namespaces/production/pods",
            json={
                "metadata": {"name": "evil-miner"},
                "spec": {"containers": [{"name": "miner", "image": "xmrig:latest"}]},
            },
        )
        assert resp.status_code == 201
        body = resp.json()
        assert body["kind"] == "Pod"
        assert body["metadata"]["name"] == "evil-miner"
        assert body["status"]["phase"] == "Pending"

    @pytest.mark.asyncio
    async def test_create_secret(self, client):
        resp = await client.post(
            "/api/v1/namespaces/production/secrets",
            json={
                "metadata": {"name": "my-secret"},
                "type": "Opaque",
                "data": {"key": "dmFsdWU="},
            },
        )
        assert resp.status_code == 201
        body = resp.json()
        assert body["kind"] == "Secret"

    @pytest.mark.asyncio
    async def test_delete_pod(self, client):
        resp = await client.delete("/api/v1/namespaces/production/pods/api-server-7b9f4c-abc12")
        assert resp.status_code == 200
        body = resp.json()
        assert body["kind"] == "Status"
        assert body["status"] == "Success"


class TestCatchAll:
    @pytest.mark.asyncio
    async def test_unknown_path_returns_404(self, client):
        resp = await client.get("/api/v1/namespaces/default/unknown-resource")
        assert resp.status_code == 404
        body = resp.json()
        assert body["kind"] == "Status"
        assert body["status"] == "Failure"
