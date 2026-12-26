import logging
import os

from dolos.models import (
    DecoyProfile,
    ProfileHost,
    ProfileInfra,
    ProfileNetwork,
    ProfileOrg,
)
from dolos.profile import load_profile as _dolos_load_profile

logger = logging.getLogger("cicdecoy.profiles.loader")

PROFILE_ENV_VAR = "DECOY_PROFILE_REF"

_DEFAULT_PROFILE = DecoyProfile(
    organization=ProfileOrg(
        name="Acme Technologies",
        domain="acmetech.io",
        industry="tech",
        size="mid-market",
    ),
    infrastructure=ProfileInfra(
        cloud_provider="aws",
        region="us-east-1",
        kubernetes=True,
        ci_cd="github-actions",
        primary_language="python",
        database="postgresql",
    ),
    users=[],
    network=ProfileNetwork(
        internal_domain="internal.acmetech.io",
        hosts=[
            ProfileHost(name="app-server-01", role="application", ip="10.0.1.10"),
            ProfileHost(name="db-primary", role="postgresql", ip="10.0.2.10"),
        ],
    ),
    content_directives=[],
)


def load_profile(name_or_path: str | None = None) -> DecoyProfile:
    if name_or_path is None:
        name_or_path = os.environ.get(PROFILE_ENV_VAR)

    if name_or_path is None:
        logger.info("No profile specified, using default tech company profile")
        return _DEFAULT_PROFILE.model_copy()

    logger.info("Loading profile: %s", name_or_path)
    profile = _dolos_load_profile(name_or_path)
    logger.info(
        "Profile loaded: org=%s, industry=%s, %d users, %d hosts",
        profile.organization.name,
        profile.organization.industry,
        len(profile.users),
        len(profile.network.hosts),
    )
    return profile


def get_default_profile() -> DecoyProfile:
    return _DEFAULT_PROFILE.model_copy()
