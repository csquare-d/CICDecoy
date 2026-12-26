import logging

logger = logging.getLogger("cicdecoy.dolos")

STATIC_FALLBACKS: dict[str, str] = {
    "aws_credentials": (
        "[default]\n"
        "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        "region = us-west-2\n"
        "\n"
        "[staging]\n"
        "aws_access_key_id = AKIAI44QH8DHBEXAMPLE\n"
        "aws_secret_access_key = je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY\n"
        "region = us-east-1\n"
    ),
    "ssh_private_key": (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
        "QyNTUxOQAAACBHKmHzLVMnDMFOIJbNBaRXzxAqwjK3GKE07k8FAAAAAAAAKBQZ2ygUGds\n"
        "oFAAAAC3NzaC1lZDI1NTE5AAAAIEcqYfMtUycMwU4gls0FpFfPECrCMrcYoTTuTwUAAAAA\n"
        "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIz\n"
        "NDU2Nzg5Ojs8PT4/QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVm\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    ),
    "ssh_config": (
        "Host bastion\n"
        "    HostName 10.0.0.1\n"
        "    User deploy\n"
        "    IdentityFile ~/.ssh/id_ed25519\n"
        "    ForwardAgent yes\n"
        "\n"
        "Host prod-db-*\n"
        "    ProxyJump bastion\n"
        "    User deploy\n"
        "    IdentityFile ~/.ssh/id_ed25519\n"
        "\n"
        "Host staging-*\n"
        "    HostName 10.0.1.%h\n"
        "    User deploy\n"
        "    ProxyJump bastion\n"
    ),
    "api_token": (
        "DOLOS_API_TOKEN=dol_live_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6\n"
        "STRIPE_SECRET_KEY=sk_test_DOLOS_PLACEHOLDER_NOT_A_REAL_KEY_00\n"
        "SENDGRID_API_KEY=SG.xR2kL9mN4pQ7wT1vY3bF5gH8jK0lM6nO\n"
    ),
    "database_dsn": ("postgresql://app_user:kT9v2mXp4qR7wL1n@prod-db-01.internal.corp:5432/production\n"),
    "kubeconfig": (
        "apiVersion: v1\n"
        "kind: Config\n"
        "clusters:\n"
        "- cluster:\n"
        "    server: https://eks-prod.us-east-1.amazonaws.com\n"
        "    certificate-authority-data: LS0tLS1CRUdJTi...\n"
        "  name: prod-cluster\n"
        "contexts:\n"
        "- context:\n"
        "    cluster: prod-cluster\n"
        "    user: deploy-user\n"
        "    namespace: default\n"
        "  name: prod\n"
        "current-context: prod\n"
        "users:\n"
        "- name: deploy-user\n"
        "  user:\n"
        "    token: eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJrdWJlcm5ldGVz\n"
    ),
    "env_file": (
        "DATABASE_URL=postgresql://deploy:tK9v2m@prod-db-01:5432/app_prod\n"
        "REDIS_URL=redis://cache-01:6379/0\n"
        "AWS_DEFAULT_REGION=us-east-1\n"
        "STRIPE_SECRET_KEY=sk_test_FAKE000000000000000000KEY\n"
        "JWT_SECRET=xK9mR2vT4pQ7wL1nB5gH8jF0kD3sY6cE\n"
        "SESSION_SECRET=aZ8bY7cX6dW5eV4fU3gT2hS1iR0jQ9kP\n"
        "SENTRY_DSN=https://abc123@o456.ingest.sentry.io/789\n"
        "LOG_LEVEL=info\n"
    ),
    "bash_history": (
        "cd /opt/deploy\n"
        "git pull origin main\n"
        "docker compose up -d\n"
        "kubectl get pods -n production\n"
        'psql -h prod-db-01 -U deploy -d app_prod -c "SELECT count(*) FROM users;"\n'
        "aws s3 ls s3://company-backups/\n"
        "docker logs api-gateway --tail 100\n"
        "kubectl rollout status deployment/api-gateway -n production\n"
        "curl -s http://prod-api-01:8080/healthz\n"
        "git log --oneline -5\n"
        "terraform plan -var-file=prod.tfvars\n"
        "cat /etc/hosts\n"
        "htop\n"
        "df -h\n"
        "uptime\n"
    ),
    "gitconfig": (
        "[user]\n"
        "    name = Deploy User\n"
        "    email = deploy@company.io\n"
        "[core]\n"
        "    editor = vim\n"
        "    autocrlf = input\n"
        "[alias]\n"
        "    co = checkout\n"
        "    br = branch\n"
        "    ci = commit\n"
        "    st = status\n"
        "    lg = log --oneline --graph\n"
        "[pull]\n"
        "    rebase = true\n"
    ),
    "document": (
        "INTERNAL - CONFIDENTIAL\n"
        "\n"
        "Project Status Report - Q4 2025\n"
        "Prepared by: Operations Team\n"
        "\n"
        "Infrastructure migration to Kubernetes is 85% complete.\n"
        "Database failover testing passed all acceptance criteria.\n"
        "Security audit findings have been remediated.\n"
    ),
}

CONTENT_TYPE_MAP: dict[str, str] = {
    "aws_key": "aws_credentials",
    "aws_credentials": "aws_credentials",
    "ssh_key": "ssh_private_key",
    "ssh_private_key": "ssh_private_key",
    "ssh_config": "ssh_config",
    "api_token": "api_token",
    "database_dsn": "database_dsn",
    "kubeconfig": "kubeconfig",
    "env_file": "env_file",
    "bash_history": "bash_history",
    "gitconfig": "gitconfig",
    "document": "document",
    "credential": "aws_credentials",
    "filesystem": "bash_history",
}


def get_static_fallback(content_type: str) -> str | None:
    mapped = CONTENT_TYPE_MAP.get(content_type, content_type)
    fallback = STATIC_FALLBACKS.get(mapped)
    if fallback:
        logger.info("Using static fallback for content type: %s", content_type)
    return fallback
