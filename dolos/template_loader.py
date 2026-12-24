"""Dolos template loader and renderer.

Loads YAML template definitions from disk and renders Jinja2 variables
in prompts and output paths using decoy profile context.
"""

import logging
from pathlib import Path

import yaml
from jinja2 import StrictUndefined
from jinja2.sandbox import SandboxedEnvironment

from dolos.models import DecoyProfile, ProfileUser, TemplateSpec, ValidationRules

logger = logging.getLogger("cicdecoy.dolos.templates")

_jinja_env = SandboxedEnvironment(undefined=StrictUndefined, keep_trailing_newline=True, autoescape=False)


def _parse_template_file(path: Path) -> TemplateSpec:
    """Parse a single YAML template file into a TemplateSpec."""
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)

    if not isinstance(raw, dict):
        raise ValueError(f"Template file {path} did not parse to a dict")

    validation_data = raw.get("validation", {})
    validation = ValidationRules(**validation_data)

    return TemplateSpec(
        name=raw["name"],
        description=raw["description"],
        content_type=raw["content_type"],
        output_path=raw["output_path"],
        honeytoken=raw.get("honeytoken", False),
        honeytoken_type=raw.get("honeytoken_type", ""),
        system_prompt=raw["system_prompt"],
        user_prompt=raw["user_prompt"],
        validation=validation,
    )


def load_templates(template_dir: str) -> list[TemplateSpec]:
    """Load all YAML templates from a directory.

    Args:
        template_dir: Path to directory containing .yaml template files.

    Returns:
        List of parsed TemplateSpec instances, sorted by name.

    Raises:
        FileNotFoundError: If template_dir does not exist.
        ValueError: If any template file is malformed.
    """
    dirpath = Path(template_dir)
    if not dirpath.is_dir():
        raise FileNotFoundError(f"Template directory not found: {template_dir}")

    templates: list[TemplateSpec] = []
    yaml_files = sorted(dirpath.glob("*.yaml"))

    if not yaml_files:
        logger.warning("No .yaml template files found in %s", template_dir)
        return templates

    for yaml_path in yaml_files:
        try:
            spec = _parse_template_file(yaml_path)
            templates.append(spec)
            logger.debug("Loaded template: %s from %s", spec.name, yaml_path.name)
        except Exception:
            logger.exception("Failed to load template from %s", yaml_path)
            raise

    logger.info("Loaded %d templates from %s", len(templates), template_dir)
    return templates


def _build_render_context(profile: DecoyProfile, user: ProfileUser) -> dict:
    """Build the Jinja2 rendering context from a profile and user."""
    return {
        "profile": profile.model_dump(),
        "user": user.model_dump(),
    }


def render_template(
    template: TemplateSpec,
    profile: DecoyProfile,
    user: ProfileUser,
) -> tuple[str, str, str]:
    """Render Jinja2 variables in a template's prompts and output path.

    Renders the system_prompt, user_prompt, and output_path fields using
    the provided profile and user context. Uses StrictUndefined to catch
    any missing template variables at render time.

    Args:
        template: The template spec to render.
        profile: The decoy profile providing organization, infrastructure,
            and network context.
        user: The specific user account for per-user path rendering.

    Returns:
        A tuple of (rendered_system_prompt, rendered_user_prompt, rendered_output_path).

    Raises:
        jinja2.UndefinedError: If a template variable is missing from the context.
    """
    ctx = _build_render_context(profile, user)

    rendered_system = _jinja_env.from_string(template.system_prompt).render(**ctx)
    rendered_user = _jinja_env.from_string(template.user_prompt).render(**ctx)
    rendered_path = _jinja_env.from_string(template.output_path).render(**ctx)

    logger.debug(
        "Rendered template '%s' for user '%s' -> path '%s'",
        template.name,
        user.username,
        rendered_path,
    )

    return rendered_system, rendered_user, rendered_path
