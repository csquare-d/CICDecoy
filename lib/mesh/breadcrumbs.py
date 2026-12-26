"""Breadcrumb weaver for the CI/CDecoy deception mesh.

Generates cross-references between deployed decoys so attackers
experience a coherent, navigable fake network.  Each breadcrumb is a
filesystem artifact planted on one decoy that references another.

Supports both the legacy DecoyProfile dataclass for backward
compatibility and the full Dolos DecoyProfile (pydantic model) for
persona-driven content generation.
"""

import hashlib
import logging
import random
from dataclasses import asdict, dataclass
from typing import Any

from lib.mesh.discovery import DecoyInfo

logger = logging.getLogger("cicdecoy.mesh.breadcrumbs")

_LANGUAGE_TOOLS = {
    "python": ["pip install", "python manage.py", "pytest", "alembic upgrade head", "celery -A worker"],
    "go": ["go build ./...", "go test ./...", "go mod tidy", "dlv debug"],
    "java": ["mvn clean install", "gradle build", "java -jar", "mvn deploy"],
    "c++": ["cmake --build .", "make -j8", "g++ -O2", "ctest --output-on-failure"],
    "typescript": ["npm run build", "npx tsc", "yarn test", "npm run lint"],
    "rust": ["cargo build --release", "cargo test", "cargo clippy"],
}

_CLOUD_TOOLS = {
    "aws": ["aws s3 ls", "aws ec2 describe-instances", "aws sts get-caller-identity"],
    "aws-govcloud": ["aws s3 ls --region us-gov-west-1", "aws sts get-caller-identity", "aws ec2 describe-vpcs"],
    "gcp": ["gcloud compute instances list", "gsutil ls", "gcloud container clusters list"],
    "azure": ["az vm list", "az storage account list", "az aks list"],
    "on-prem": ["ping -c 3 gateway", "traceroute historian-db", "nmap -sP 192.168.100.0/24"],
}

_K8S_COMMANDS = [
    "kubectl get pods -n {ns}",
    "kubectl logs -f deployment/{app} -n {ns}",
    "kubectl rollout status deployment/{app} -n {ns}",
    "helm upgrade --install {app} ./charts/{app}",
]

_DB_URL_SCHEMES = {
    "postgresql": "postgresql://{user}:{secret}@{host}:{port}/{db}",
    "mysql": "mysql://{user}:{secret}@{host}:{port}/{db}",
    "oracle": "oracle://{user}:{secret}@{host}:1521/{db}",
    "historian-db": "http://{host}:8086/api/v2/write?bucket={db}",
}


@dataclass
class DecoyProfile:
    organization: str = "Acme Corp"
    domain: str = "internal.acme.io"
    usernames: list[str] | None = None

    def __post_init__(self):
        if self.usernames is None:
            self.usernames = ["deploy", "svc-prod", "admin"]


def _extract_compat_profile(profile):
    if isinstance(profile, DecoyProfile):
        return profile

    try:
        usernames = [u.username for u in profile.users] if profile.users else ["deploy", "svc-prod", "admin"]
        return DecoyProfile(
            organization=profile.organization.name,
            domain=profile.network.internal_domain,
            usernames=usernames,
        )
    except AttributeError:
        return DecoyProfile()


def _get_dolos_profile(profile):
    if profile is None:
        return None
    try:
        _ = profile.infrastructure
        return profile
    except AttributeError:
        return None


@dataclass
class Breadcrumb:
    target_decoy: str
    artifact_type: str
    content: str
    references_decoy: str
    is_honeytoken: bool = True

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Breadcrumb":
        return cls(**{k: data[k] for k in cls.__dataclass_fields__ if k in data})


_ARTIFACT_GENERATORS: dict[str, Any] = {}


def _register(artifact_type: str):
    def decorator(fn):
        _ARTIFACT_GENERATORS[artifact_type] = fn
        return fn

    return decorator


@_register("ssh_config")
def _gen_ssh_config(source: DecoyInfo, target: DecoyInfo, profile: DecoyProfile) -> str:
    user = random.choice(profile.usernames)
    return (
        f"Host {target.hostname}\n"
        f"    HostName {target.ip}\n"
        f"    Port {target.port}\n"
        f"    User {user}\n"
        f"    IdentityFile ~/.ssh/id_ed25519\n"
    )


@_register("bash_history")
def _gen_bash_history(source: DecoyInfo, target: DecoyInfo, profile: DecoyProfile) -> str:
    user = random.choice(profile.usernames)
    base_lines = [
        f"ssh {user}@{target.hostname}",
        f"ping -c 3 {target.hostname}",
        f"curl -s http://{target.hostname}:{target.port}/health",
        f"scp ./deploy.tar.gz {user}@{target.hostname}:/tmp/",
    ]

    dolos = _get_dolos_profile(_ACTIVE_DOLOS_PROFILE)
    if dolos is not None:
        lang = dolos.infrastructure.primary_language.lower()
        lang_cmds = _LANGUAGE_TOOLS.get(lang, [])
        if lang_cmds:
            base_lines.extend(lang_cmds[:2])

        cloud = dolos.infrastructure.cloud_provider.lower()
        cloud_cmds = _CLOUD_TOOLS.get(cloud, [])
        if cloud_cmds:
            base_lines.append(random.choice(cloud_cmds))

        if dolos.infrastructure.kubernetes:
            ns = "production"
            app = target.hostname.split("-")[0] if "-" in target.hostname else target.hostname
            k8s_cmd = random.choice(_K8S_COMMANDS).format(ns=ns, app=app)
            base_lines.append(k8s_cmd)

    return random.choice(base_lines)


@_register("env_file")
def _gen_env_file(source: DecoyInfo, target: DecoyInfo, profile: DecoyProfile) -> str:
    secret = hashlib.sha256(f"{source.name}-{target.name}".encode()).hexdigest()[:24]

    dolos = _get_dolos_profile(_ACTIVE_DOLOS_PROFILE)
    db_type = "postgresql"
    if dolos is not None:
        db_type = dolos.infrastructure.database.lower()

    if target.service_type in ("mysql", "postgresql", "postgres", "oracle"):
        scheme = _DB_URL_SCHEMES.get(db_type, _DB_URL_SCHEMES["postgresql"])
        return "DATABASE_URL=" + scheme.format(
            user="app",
            secret=secret,
            host=target.hostname,
            port=target.port,
            db="prod",
        )
    if target.service_type in ("http", "https"):
        return f"API_ENDPOINT=http://{target.hostname}:{target.port}/api/v1"
    return f"SERVICE_URL={target.hostname}:{target.port}"


@_register("hosts_entry")
def _gen_hosts_entry(source: DecoyInfo, target: DecoyInfo, profile: DecoyProfile) -> str:
    return f"{target.ip} {target.hostname} {target.hostname}.{profile.domain}"


@_register("known_hosts")
def _gen_known_hosts(source: DecoyInfo, target: DecoyInfo, profile: DecoyProfile) -> str:
    fake_key = hashlib.sha256(f"hostkey-{target.name}".encode()).hexdigest()
    return f"{target.hostname},{target.ip} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA{fake_key[:44]}"


_ACTIVE_DOLOS_PROFILE = None


_SERVICE_ARTIFACT_MAP = {
    "ssh": ["ssh_config", "bash_history", "known_hosts", "hosts_entry"],
    "http": ["env_file", "bash_history", "hosts_entry"],
    "https": ["env_file", "bash_history", "hosts_entry"],
    "mysql": ["env_file", "hosts_entry"],
    "postgresql": ["env_file", "hosts_entry"],
    "postgres": ["env_file", "hosts_entry"],
}


class BreadcrumbWeaver:
    """Generates cross-reference breadcrumbs between decoys."""

    def __init__(self, min_refs_per_decoy: int = 1, max_refs_per_decoy: int = 3):
        self._min_refs = min_refs_per_decoy
        self._max_refs = max_refs_per_decoy

    def weave(self, fleet: list[DecoyInfo], profile=None) -> list[Breadcrumb]:
        global _ACTIVE_DOLOS_PROFILE

        if len(fleet) < 2:
            return []

        if profile is None:
            profile = DecoyProfile()
            _ACTIVE_DOLOS_PROFILE = None
        else:
            _ACTIVE_DOLOS_PROFILE = profile
            profile = _extract_compat_profile(profile)

        breadcrumbs: list[Breadcrumb] = []

        for source in fleet:
            others = [d for d in fleet if d.name != source.name]
            if not others:
                continue

            num_refs = min(len(others), random.randint(self._min_refs, self._max_refs))
            targets = random.sample(others, num_refs)

            for target in targets:
                artifact_types = _SERVICE_ARTIFACT_MAP.get(target.service_type, ["hosts_entry", "bash_history"])
                chosen_type = random.choice(artifact_types)
                generator = _ARTIFACT_GENERATORS.get(chosen_type)
                if not generator:
                    continue

                content = generator(source, target, profile)
                breadcrumbs.append(
                    Breadcrumb(
                        target_decoy=source.name,
                        artifact_type=chosen_type,
                        content=content,
                        references_decoy=target.name,
                        is_honeytoken=True,
                    )
                )

        all_targets = {b.target_decoy for b in breadcrumbs}
        unreferenced = [d for d in fleet if d.name not in all_targets]
        for decoy in unreferenced:
            others = [d for d in fleet if d.name != decoy.name]
            if not others:
                continue
            target = random.choice(others)
            content = _gen_hosts_entry(decoy, target, profile)
            breadcrumbs.append(
                Breadcrumb(
                    target_decoy=decoy.name,
                    artifact_type="hosts_entry",
                    content=content,
                    references_decoy=target.name,
                    is_honeytoken=True,
                )
            )

        return breadcrumbs
