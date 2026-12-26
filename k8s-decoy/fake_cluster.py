import base64
import hashlib
import time


def _honeytoken(label: str) -> str:
    tag = hashlib.sha256(label.encode()).hexdigest()[:16]
    return base64.b64encode(f"CICDECOY-HONEY-{tag}".encode()).decode()


FAKE_CLUSTER = {
    "namespaces": ["default", "kube-system", "production", "staging", "monitoring"],
    "pods": {
        "default": [
            {"name": "nginx-ingress-6f7b8c-xk9q2", "status": "Running", "image": "nginx:1.25.3"},
        ],
        "kube-system": [
            {
                "name": "coredns-5d78c9869d-ab1c2",
                "status": "Running",
                "image": "registry.k8s.io/coredns/coredns:v1.11.1",
            },
            {"name": "etcd-master-0", "status": "Running", "image": "registry.k8s.io/etcd:3.5.12-0"},
            {"name": "kube-proxy-7h4m9", "status": "Running", "image": "registry.k8s.io/kube-proxy:v1.29.2"},
        ],
        "production": [
            {"name": "api-server-7b9f4c-abc12", "status": "Running", "image": "acme/api:v2.1.4"},
            {"name": "worker-5d8e3a-def34", "status": "Running", "image": "acme/worker:v2.1.4"},
            {"name": "redis-master-0", "status": "Running", "image": "redis:7.2"},
        ],
        "staging": [
            {"name": "api-server-9c3e1a-stg01", "status": "Running", "image": "acme/api:v2.2.0-rc1"},
            {"name": "worker-2f7b4d-stg02", "status": "CrashLoopBackOff", "image": "acme/worker:v2.2.0-rc1"},
        ],
        "monitoring": [
            {"name": "prometheus-server-0", "status": "Running", "image": "prom/prometheus:v2.49.1"},
            {"name": "grafana-6c8d4b-mn3p7", "status": "Running", "image": "grafana/grafana:10.3.1"},
        ],
    },
    "secrets": {
        "default": [
            {"name": "default-token-x9k2m", "type": "kubernetes.io/service-account-token"},
        ],
        "kube-system": [
            {"name": "kube-proxy-token-7h4m9", "type": "kubernetes.io/service-account-token"},
        ],
        "production": [
            {"name": "api-database-url", "type": "Opaque"},
            {"name": "stripe-api-key", "type": "Opaque"},
            {"name": "acme-tls", "type": "kubernetes.io/tls"},
            {"name": "aws-credentials", "type": "Opaque"},
        ],
        "staging": [
            {"name": "staging-db-url", "type": "Opaque"},
        ],
        "monitoring": [
            {"name": "grafana-admin", "type": "Opaque"},
        ],
    },
    "configmaps": {
        "default": [
            {
                "name": "kube-root-ca.crt",
                "data": {"ca.crt": "-----BEGIN CERTIFICATE-----\nMIIC...\n-----END CERTIFICATE-----"},
            },
        ],
        "production": [
            {
                "name": "api-config",
                "data": {
                    "DATABASE_HOST": "db-prod.internal.acme.io",
                    "REDIS_HOST": "redis-prod.internal.acme.io",
                    "LOG_LEVEL": "warn",
                },
            },
            {"name": "feature-flags", "data": {"ENABLE_V2_CHECKOUT": "true", "BETA_USERS": "500"}},
        ],
        "monitoring": [
            {"name": "prometheus-config", "data": {"scrape_interval": "15s", "evaluation_interval": "15s"}},
        ],
    },
    "services": {
        "default": [
            {
                "name": "kubernetes",
                "type": "ClusterIP",
                "cluster_ip": "10.96.0.1",
                "ports": [{"port": 443, "protocol": "TCP"}],
            },
        ],
        "production": [
            {
                "name": "api-server",
                "type": "ClusterIP",
                "cluster_ip": "10.96.14.201",
                "ports": [{"port": 8080, "protocol": "TCP"}],
            },
            {
                "name": "redis-master",
                "type": "ClusterIP",
                "cluster_ip": "10.96.14.55",
                "ports": [{"port": 6379, "protocol": "TCP"}],
            },
            {
                "name": "api-lb",
                "type": "LoadBalancer",
                "cluster_ip": "10.96.14.202",
                "ports": [{"port": 443, "protocol": "TCP"}],
            },
        ],
        "monitoring": [
            {
                "name": "prometheus",
                "type": "ClusterIP",
                "cluster_ip": "10.96.20.10",
                "ports": [{"port": 9090, "protocol": "TCP"}],
            },
            {
                "name": "grafana",
                "type": "NodePort",
                "cluster_ip": "10.96.20.11",
                "ports": [{"port": 3000, "protocol": "TCP", "nodePort": 30300}],
            },
        ],
    },
    "nodes": [
        {
            "name": "node-pool-a-01",
            "status": "Ready",
            "roles": "control-plane",
            "version": "v1.29.2",
            "os_image": "Ubuntu 22.04.3 LTS",
            "internal_ip": "10.0.1.10",
        },
        {
            "name": "node-pool-a-02",
            "status": "Ready",
            "roles": "worker",
            "version": "v1.29.2",
            "os_image": "Ubuntu 22.04.3 LTS",
            "internal_ip": "10.0.1.11",
        },
        {
            "name": "node-pool-a-03",
            "status": "Ready",
            "roles": "worker",
            "version": "v1.29.2",
            "os_image": "Ubuntu 22.04.3 LTS",
            "internal_ip": "10.0.1.12",
        },
    ],
    "deployments": {
        "production": [
            {"name": "api-server", "replicas": 3, "available": 3, "image": "acme/api:v2.1.4"},
            {"name": "worker", "replicas": 2, "available": 2, "image": "acme/worker:v2.1.4"},
        ],
        "staging": [
            {"name": "api-server", "replicas": 1, "available": 1, "image": "acme/api:v2.2.0-rc1"},
            {"name": "worker", "replicas": 1, "available": 0, "image": "acme/worker:v2.2.0-rc1"},
        ],
        "monitoring": [
            {"name": "grafana", "replicas": 1, "available": 1, "image": "grafana/grafana:10.3.1"},
        ],
    },
    "clusterroles": [
        {"name": "cluster-admin", "rules_count": 1},
        {"name": "admin", "rules_count": 12},
        {"name": "edit", "rules_count": 10},
        {"name": "view", "rules_count": 8},
        {"name": "system:node", "rules_count": 6},
    ],
    "clusterrolebindings": [
        {"name": "cluster-admin", "role": "cluster-admin", "subjects": [{"kind": "Group", "name": "system:masters"}]},
        {"name": "system:node", "role": "system:node", "subjects": [{"kind": "Group", "name": "system:nodes"}]},
        {"name": "admin-binding", "role": "admin", "subjects": [{"kind": "User", "name": "admin@acme.io"}]},
    ],
}

SECRET_DATA = {
    "production": {
        "api-database-url": {
            "DB_HOST": _honeytoken("prod-db-host"),
            "DB_PASSWORD": _honeytoken("prod-db-pass"),
            "DB_USER": _honeytoken("prod-db-user"),
        },
        "stripe-api-key": {
            "STRIPE_SECRET_KEY": _honeytoken("stripe-secret"),
            "STRIPE_PUBLISHABLE_KEY": _honeytoken("stripe-pub"),
        },
        "acme-tls": {
            "tls.crt": _honeytoken("acme-tls-crt"),
            "tls.key": _honeytoken("acme-tls-key"),
        },
        "aws-credentials": {
            "AWS_ACCESS_KEY_ID": _honeytoken("aws-key-id"),
            "AWS_SECRET_ACCESS_KEY": _honeytoken("aws-secret"),
        },
    },
    "default": {
        "default-token-x9k2m": {
            "token": _honeytoken("default-sa-token"),
            "ca.crt": _honeytoken("default-ca"),
            "namespace": base64.b64encode(b"default").decode(),
        },
    },
    "kube-system": {
        "kube-proxy-token-7h4m9": {
            "token": _honeytoken("kube-proxy-token"),
        },
    },
    "staging": {
        "staging-db-url": {
            "DB_HOST": _honeytoken("staging-db-host"),
            "DB_PASSWORD": _honeytoken("staging-db-pass"),
        },
    },
    "monitoring": {
        "grafana-admin": {
            "admin-user": _honeytoken("grafana-user"),
            "admin-password": _honeytoken("grafana-pass"),
        },
    },
}


def get_namespaces():
    return FAKE_CLUSTER["namespaces"]


def get_pods(namespace: str):
    return FAKE_CLUSTER["pods"].get(namespace, [])


def get_secrets(namespace: str):
    return FAKE_CLUSTER["secrets"].get(namespace, [])


def get_secret_detail(namespace: str, name: str):
    ns_secrets = SECRET_DATA.get(namespace, {})
    return ns_secrets.get(name)


def get_configmaps(namespace: str):
    return FAKE_CLUSTER["configmaps"].get(namespace, [])


def get_configmap_detail(namespace: str, name: str):
    for cm in FAKE_CLUSTER["configmaps"].get(namespace, []):
        if cm["name"] == name:
            return cm
    return None


def get_services(namespace: str):
    return FAKE_CLUSTER["services"].get(namespace, [])


def get_nodes():
    return FAKE_CLUSTER["nodes"]


def get_deployments(namespace: str):
    return FAKE_CLUSTER["deployments"].get(namespace, [])


def get_clusterroles():
    return FAKE_CLUSTER["clusterroles"]


def get_clusterrolebindings():
    return FAKE_CLUSTER["clusterrolebindings"]


def uid_for(kind: str, name: str, namespace: str = "") -> str:
    seed = f"{kind}/{namespace}/{name}"
    return hashlib.sha256(seed.encode()).hexdigest()[:36]


def now_rfc3339() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
