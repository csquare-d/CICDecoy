import base64
import hashlib

from dolos.models import DecoyProfile


def _honeytoken(label: str) -> str:
    tag = hashlib.sha256(label.encode()).hexdigest()[:16]
    return base64.b64encode(f"CICDECOY-HONEY-{tag}".encode()).decode()


_LANGUAGE_IMAGES = {
    "python": ["python:3.12-slim", "tiangolo/uvicorn-gunicorn:python3.12"],
    "go": ["golang:1.22-alpine", "gcr.io/distroless/static-debian12"],
    "java": ["eclipse-temurin:21-jre", "amazoncorretto:21"],
    "c++": ["gcc:13", "ubuntu:22.04"],
    "typescript": ["node:20-alpine", "node:20-slim"],
    "rust": ["rust:1.77-slim", "debian:bookworm-slim"],
}

_INDUSTRY_NAMESPACES = {
    "fintech": ["default", "kube-system", "payments", "api", "monitoring", "compliance"],
    "healthcare": ["default", "kube-system", "ehr", "imaging", "api", "audit"],
    "defense": ["default", "kube-system", "mission-apps", "build", "monitoring", "classified"],
    "government": ["default", "kube-system", "portal", "auth", "api", "audit"],
    "tech": ["default", "kube-system", "production", "staging", "monitoring", "platform"],
    "critical_infrastructure": ["default", "kube-system", "scada", "monitoring", "historian"],
}

_INDUSTRY_SECRETS = {
    "fintech": [
        ("payments", "stripe-api-key", "Opaque"),
        ("payments", "database-credentials", "Opaque"),
        ("api", "jwt-signing-key", "Opaque"),
        ("compliance", "pci-audit-token", "Opaque"),
    ],
    "healthcare": [
        ("ehr", "ehr-database-url", "Opaque"),
        ("ehr", "fhir-api-key", "Opaque"),
        ("imaging", "pacs-credentials", "Opaque"),
        ("api", "hipaa-audit-token", "Opaque"),
    ],
    "defense": [
        ("mission-apps", "program-db-credentials", "Opaque"),
        ("build", "jenkins-api-token", "Opaque"),
        ("classified", "cui-encryption-key", "Opaque"),
        ("mission-apps", "vpn-psk", "Opaque"),
    ],
    "government": [
        ("portal", "ldap-bind-credentials", "Opaque"),
        ("auth", "pki-ca-key", "Opaque"),
        ("api", "fedramp-audit-token", "Opaque"),
        ("portal", "sharepoint-service-account", "Opaque"),
    ],
    "tech": [
        ("production", "api-database-url", "Opaque"),
        ("production", "redis-auth", "Opaque"),
        ("platform", "argocd-admin", "Opaque"),
        ("monitoring", "grafana-admin", "Opaque"),
    ],
    "critical_infrastructure": [
        ("scada", "historian-db-credentials", "Opaque"),
        ("scada", "plc-gateway-auth", "Opaque"),
        ("monitoring", "alerting-webhook", "Opaque"),
    ],
}

_INDUSTRY_CONFIGMAPS = {
    "fintech": [
        ("payments", "payment-service-config", {"STRIPE_WEBHOOK_PATH": "/webhooks/stripe", "CURRENCY": "USD"}),
        ("api", "api-config", {"LOG_LEVEL": "info", "RATE_LIMIT": "1000/min"}),
    ],
    "healthcare": [
        ("ehr", "ehr-config", {"FHIR_VERSION": "R4", "HL7_ENDPOINT": "/api/fhir"}),
        ("imaging", "pacs-config", {"DICOM_PORT": "11112", "STORAGE_PATH": "/data/dicom"}),
    ],
    "defense": [
        (
            "mission-apps",
            "app-config",
            {"CUI_BANNER": "CONTROLLED UNCLASSIFIED INFORMATION", "NIST_PROFILE": "800-171"},
        ),
        ("build", "jenkins-config", {"BUILD_TIMEOUT": "3600", "ARTIFACT_RETENTION": "90d"}),
    ],
    "government": [
        ("portal", "portal-config", {"AUTH_METHOD": "CAC/PIV", "SESSION_TIMEOUT": "900"}),
        ("auth", "pki-config", {"CA_ISSUER": "DoD Root CA 3", "CRL_URL": "http://pki-ca.internal.brm.gov/crl"}),
    ],
    "tech": [
        ("production", "api-config", {"LOG_LEVEL": "warn", "CORS_ORIGINS": "*.nebulabyte.io"}),
        ("platform", "argocd-config", {"SYNC_POLICY": "automated", "PRUNE": "true"}),
    ],
    "critical_infrastructure": [
        ("scada", "scada-config", {"POLL_INTERVAL_MS": "1000", "MODBUS_TIMEOUT": "5000"}),
        ("historian", "historian-config", {"RETENTION_DAYS": "365", "COMPRESSION": "true"}),
    ],
}

_INDUSTRY_ALIASES = {
    "cloud infrastructure": "tech",
    "startup": "tech",
    "finance": "fintech",
}


def _resolve_industry(profile: DecoyProfile) -> str:
    industry = profile.organization.industry.lower().strip()
    if industry in _INDUSTRY_NAMESPACES:
        return industry
    return _INDUSTRY_ALIASES.get(industry, "tech")


def _build_pods(profile: DecoyProfile, industry: str) -> dict:
    org_prefix = profile.organization.name.lower().replace(" ", "-").replace("&", "and")[:20]
    lang = profile.infrastructure.primary_language.lower()
    base_images = _LANGUAGE_IMAGES.get(lang, _LANGUAGE_IMAGES["python"])

    namespaces = _INDUSTRY_NAMESPACES.get(industry, _INDUSTRY_NAMESPACES["tech"])
    pods = {}

    for ns in namespaces:
        ns_pods = []
        if ns == "kube-system":
            ns_pods = [
                {
                    "name": "coredns-5d78c9869d-ab1c2",
                    "status": "Running",
                    "image": "registry.k8s.io/coredns/coredns:v1.11.1",
                },
                {"name": "kube-proxy-7h4m9", "status": "Running", "image": "registry.k8s.io/kube-proxy:v1.29.2"},
            ]
        elif ns == "default":
            ns_pods = [
                {"name": "nginx-ingress-6f7b8c-xk9q2", "status": "Running", "image": "nginx:1.25.3"},
            ]
        elif ns == "monitoring":
            ns_pods = [
                {"name": "prometheus-server-0", "status": "Running", "image": "prom/prometheus:v2.49.1"},
                {"name": "grafana-6c8d4b-mn3p7", "status": "Running", "image": "grafana/grafana:10.3.1"},
            ]
        else:
            suffix_a = hashlib.sha256(f"{ns}-a".encode()).hexdigest()[:5]
            suffix_b = hashlib.sha256(f"{ns}-b".encode()).hexdigest()[:5]
            ns_pods = [
                {
                    "name": f"{org_prefix}-{ns}-{suffix_a}",
                    "status": "Running",
                    "image": f"{org_prefix}/{ns}-svc:v1.0.0",
                },
                {"name": f"{org_prefix}-worker-{suffix_b}", "status": "Running", "image": base_images[0]},
            ]
        pods[ns] = ns_pods

    return pods


def _build_secrets(profile: DecoyProfile, industry: str) -> dict:
    secrets = {}
    namespaces = _INDUSTRY_NAMESPACES.get(industry, _INDUSTRY_NAMESPACES["tech"])

    for ns in namespaces:
        ns_secrets = [{"name": f"{ns}-token-sa", "type": "kubernetes.io/service-account-token"}]
        secrets[ns] = ns_secrets

    for ns, name, secret_type in _INDUSTRY_SECRETS.get(industry, _INDUSTRY_SECRETS["tech"]):
        if ns not in secrets:
            secrets[ns] = []
        secrets[ns].append({"name": name, "type": secret_type})

    return secrets


def _build_secret_data(profile: DecoyProfile, industry: str) -> dict:
    data = {}
    for ns, name, _ in _INDUSTRY_SECRETS.get(industry, _INDUSTRY_SECRETS["tech"]):
        if ns not in data:
            data[ns] = {}
        data[ns][name] = {
            "credential": _honeytoken(f"{profile.organization.domain}-{ns}-{name}"),
        }
    return data


def _build_configmaps(profile: DecoyProfile, industry: str) -> dict:
    configmaps = {}
    domain = profile.network.internal_domain

    for ns, name, raw_data in _INDUSTRY_CONFIGMAPS.get(industry, _INDUSTRY_CONFIGMAPS["tech"]):
        if ns not in configmaps:
            configmaps[ns] = []
        cm_data = dict(raw_data)
        cm_data["INTERNAL_DOMAIN"] = domain
        configmaps[ns].append({"name": name, "data": cm_data})

    return configmaps


def _build_services(profile: DecoyProfile, industry: str) -> dict:
    namespaces = _INDUSTRY_NAMESPACES.get(industry, _INDUSTRY_NAMESPACES["tech"])
    services = {
        "default": [
            {
                "name": "kubernetes",
                "type": "ClusterIP",
                "cluster_ip": "10.96.0.1",
                "ports": [{"port": 443, "protocol": "TCP"}],
            },
        ],
    }
    base_ip = 10
    for ns in namespaces:
        if ns in ("default", "kube-system"):
            continue
        services.setdefault(ns, []).append(
            {
                "name": f"{ns}-svc",
                "type": "ClusterIP",
                "cluster_ip": f"10.96.{base_ip}.1",
                "ports": [{"port": 8080, "protocol": "TCP"}],
            }
        )
        base_ip += 1

    return services


def _build_nodes(profile: DecoyProfile) -> list:
    cloud = profile.infrastructure.cloud_provider.lower()
    if "gcp" in cloud:
        os_image = "Container-Optimized OS from Google"
    elif "azure" in cloud:
        os_image = "Ubuntu 22.04.3 LTS"
    else:
        os_image = "Amazon Linux 2023"

    return [
        {
            "name": "node-pool-a-01",
            "status": "Ready",
            "roles": "control-plane",
            "version": "v1.29.2",
            "os_image": os_image,
            "internal_ip": "10.0.1.10",
        },
        {
            "name": "node-pool-a-02",
            "status": "Ready",
            "roles": "worker",
            "version": "v1.29.2",
            "os_image": os_image,
            "internal_ip": "10.0.1.11",
        },
        {
            "name": "node-pool-a-03",
            "status": "Ready",
            "roles": "worker",
            "version": "v1.29.2",
            "os_image": os_image,
            "internal_ip": "10.0.1.12",
        },
    ]


def generate_cluster_state(profile: DecoyProfile) -> dict:
    industry = _resolve_industry(profile)
    namespaces = _INDUSTRY_NAMESPACES.get(industry, _INDUSTRY_NAMESPACES["tech"])

    return {
        "namespaces": namespaces,
        "pods": _build_pods(profile, industry),
        "secrets": _build_secrets(profile, industry),
        "secret_data": _build_secret_data(profile, industry),
        "configmaps": _build_configmaps(profile, industry),
        "services": _build_services(profile, industry),
        "nodes": _build_nodes(profile),
    }
