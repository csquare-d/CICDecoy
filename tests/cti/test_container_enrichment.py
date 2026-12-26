"""
CI/CDecoy -- Container/Kubernetes Enrichment Tests (v0.3.0)

Tests for container attack pattern detection in cti/enrichment.py.
"""

from enrichment import classify_command


class TestDeployContainer:
    def test_docker_run(self):
        result = classify_command("docker run -it ubuntu /bin/bash")
        assert any(t["technique_id"] == "T1610" for t in result["mitre_techniques"])

    def test_docker_create(self):
        result = classify_command("docker create --name test alpine")
        assert any(t["technique_id"] == "T1610" for t in result["mitre_techniques"])

    def test_kubectl_run(self):
        result = classify_command("kubectl run nginx --image=nginx")
        assert any(t["technique_id"] == "T1610" for t in result["mitre_techniques"])

    def test_ctr_run(self):
        result = classify_command("ctr run docker.io/library/alpine:latest test")
        assert any(t["technique_id"] == "T1610" for t in result["mitre_techniques"])


class TestEscapeToHost:
    def test_core_pattern_write(self):
        result = classify_command("echo '|/tmp/exploit' > /proc/sys/kernel/core_pattern")
        assert any(t["technique_id"] == "T1611" for t in result["mitre_techniques"])

    def test_nsenter(self):
        result = classify_command("nsenter --target 1 --mount --uts --ipc --net --pid")
        assert any(t["technique_id"] == "T1611" for t in result["mitre_techniques"])

    def test_docker_socket_access(self):
        result = classify_command("curl --unix-socket /var/run/docker.sock http://localhost/containers/json")
        assert any(t["technique_id"] == "T1611" for t in result["mitre_techniques"])

    def test_docker_h_flag(self):
        result = classify_command("docker -H unix:///var/run/docker.sock ps")
        assert any(t["technique_id"] == "T1611" for t in result["mitre_techniques"])

    def test_cdk_evaluate(self):
        result = classify_command("cdk evaluate")
        assert any(t["technique_id"] == "T1611" for t in result["mitre_techniques"])

    def test_cdk_exploit(self):
        result = classify_command("cdk exploit shim-pwn")
        assert any(t["technique_id"] == "T1611" for t in result["mitre_techniques"])

    def test_cdk_auto_escape(self):
        result = classify_command("cdk auto-escape")
        assert any(t["technique_id"] == "T1611" for t in result["mitre_techniques"])

    def test_deepce(self):
        result = classify_command("./deepce.sh")
        assert any(t["technique_id"] == "T1611" for t in result["mitre_techniques"])

    def test_deepce_no_extension(self):
        result = classify_command("bash deepce")
        assert any(t["technique_id"] == "T1611" for t in result["mitre_techniques"])

    def test_escape_severity_critical(self):
        result = classify_command("nsenter --target 1 --mount")
        assert result["severity"] == "critical"


class TestContainerDiscovery:
    def test_kubectl_get_pods(self):
        result = classify_command("kubectl get pods")
        assert any(t["technique_id"] == "T1613" for t in result["mitre_techniques"])

    def test_kubectl_get_secrets(self):
        result = classify_command("kubectl get secrets")
        assert any(t["technique_id"] == "T1613" for t in result["mitre_techniques"])

    def test_kubectl_get_configmaps(self):
        result = classify_command("kubectl get configmaps")
        assert any(t["technique_id"] == "T1613" for t in result["mitre_techniques"])

    def test_docker_ps(self):
        result = classify_command("docker ps -a")
        assert any(t["technique_id"] == "T1613" for t in result["mitre_techniques"])

    def test_docker_inspect(self):
        result = classify_command("docker inspect container_name")
        assert any(t["technique_id"] == "T1613" for t in result["mitre_techniques"])

    def test_crictl(self):
        result = classify_command("crictl pods")
        assert any(t["technique_id"] == "T1613" for t in result["mitre_techniques"])


class TestContainerAPI:
    def test_kubernetes_default_svc(self):
        result = classify_command("curl https://kubernetes.default.svc/api/v1/namespaces")
        assert any(t["technique_id"] == "T1552.007" for t in result["mitre_techniques"])

    def test_service_account_token(self):
        result = classify_command("cat /var/run/secrets/kubernetes.io/serviceaccount/token")
        assert any(t["technique_id"] == "T1552.007" for t in result["mitre_techniques"])


class TestContainerOrchestrationJob:
    def test_kubectl_create_job(self):
        result = classify_command("kubectl create job pwn --image=evil")
        assert any(t["technique_id"] == "T1053.007" for t in result["mitre_techniques"])

    def test_kubectl_create_cronjob(self):
        result = classify_command("kubectl create cronjob backdoor --image=evil --schedule='*/5 * * * *'")
        assert any(t["technique_id"] == "T1053.007" for t in result["mitre_techniques"])


class TestEtcdAbuse:
    def test_etcdctl_get(self):
        result = classify_command("etcdctl get / --prefix --keys-only")
        assert any(t["technique_id"] == "T1552.001" for t in result["mitre_techniques"])


class TestContainerToolSignatures:
    def test_cdk_tool_detected(self):
        result = classify_command("cdk evaluate")
        assert "cdk" in result["tool_signatures"]

    def test_deepce_tool_detected(self):
        result = classify_command("deepce.sh")
        assert "deepce" in result["tool_signatures"]
