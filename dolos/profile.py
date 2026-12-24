# CI/CDecoy -- Dolos Profile Loader
# dolos/profile.py
#
# Loads DecoyProfile definitions from YAML files. Supports loading
# by absolute/relative file path or by built-in profile name from
# the bundled profiles directory.

import logging
from pathlib import Path

import yaml

from dolos.models import DecoyProfile

logger = logging.getLogger("cicdecoy.dolos")

PROFILES_DIR = Path(__file__).parent / "profiles"


def _resolve_profile_path(name_or_path: str) -> Path:
    """Resolve a profile name or path to an actual file path.

    If the argument looks like a file path (contains a separator or ends
    in .yaml/.yml), treat it as-is. Otherwise look for a matching
    built-in profile in the bundled profiles directory.
    """
    candidate = Path(name_or_path)

    # Direct file path
    if candidate.suffix in (".yaml", ".yml") and candidate.exists():
        return candidate

    # Built-in profile by name (with or without extension)
    for suffix in (".yaml", ".yml"):
        builtin = PROFILES_DIR / f"{name_or_path}{suffix}"
        if builtin.exists():
            return builtin

    # Fall back: maybe the caller gave a relative path without extension
    for suffix in (".yaml", ".yml"):
        fallback = candidate.with_suffix(suffix)
        if fallback.exists():
            return fallback

    raise FileNotFoundError(
        f"Profile not found: '{name_or_path}'. "
        f"Looked in {PROFILES_DIR} and current directory. "
        f"Available built-in profiles: {list_builtin_profiles()}"
    )


def list_builtin_profiles() -> list[str]:
    """Return names of all built-in profiles (without extension)."""
    if not PROFILES_DIR.is_dir():
        return []
    return sorted(p.stem for p in PROFILES_DIR.glob("*.yaml"))


def load_profile(name_or_path: str) -> DecoyProfile:
    """Load and validate a DecoyProfile from a YAML file.

    Args:
        name_or_path: Either a built-in profile name (e.g. 'sre-workstation')
                      or a path to a YAML file.

    Returns:
        Validated DecoyProfile instance.

    Raises:
        FileNotFoundError: If the profile cannot be located.
        pydantic.ValidationError: If the YAML content fails schema validation.
    """
    path = _resolve_profile_path(name_or_path)
    logger.info("Loading profile from %s", path)

    with open(path, encoding="utf-8") as f:
        raw = yaml.safe_load(f)

    if not isinstance(raw, dict):
        raise ValueError(f"Profile YAML must be a mapping, got {type(raw).__name__}")

    profile = DecoyProfile.model_validate(raw)
    logger.info(
        "Profile loaded: org=%s, users=%d, hosts=%d",
        profile.organization.name,
        len(profile.users),
        len(profile.network.hosts),
    )
    return profile
