"""
Dolos template loader tests.

Verifies loading templates from directories, handling malformed YAML,
rendering templates with profile context, and output path rendering.
"""

import textwrap

import pytest
import yaml
from jinja2 import UndefinedError

from dolos.models import (
    DecoyProfile,
    ProfileHost,
    ProfileInfra,
    ProfileNetwork,
    ProfileOrg,
    ProfileUser,
    TemplateSpec,
)
from dolos.template_loader import load_templates, render_template

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_template_yaml(path, name="test_template", content_type="filesystem"):
    """Write a valid YAML template file."""
    content = textwrap.dedent(f"""\
        name: {name}
        description: "A test template"
        content_type: {content_type}
        output_path: "home/{{{{ user.username }}}}/.bash_history"
        system_prompt: "You are generating test content."
        user_prompt: "Generate a bash history for {{{{ user.username }}}}."
    """)
    path.write_text(content)


def _sample_profile() -> DecoyProfile:
    return DecoyProfile(
        organization=ProfileOrg(name="TestOrg", domain="test.io", industry="tech", size="startup"),
        infrastructure=ProfileInfra(),
        users=[ProfileUser(username="jchen", role="sre", sudo=True, full_name="Jamie Chen")],
        network=ProfileNetwork(
            internal_domain="internal.test.io",
            hosts=[ProfileHost(name="db-01", role="postgresql", ip="10.0.0.1")],
        ),
    )


def _sample_template(**overrides) -> TemplateSpec:
    defaults = {
        "name": "test",
        "description": "test",
        "content_type": "filesystem",
        "output_path": "home/{{ user.username }}/.bash_history",
        "system_prompt": "You are generating content for {{ user.username }}.",
        "user_prompt": "Generate a bash history.",
    }
    defaults.update(overrides)
    return TemplateSpec(**defaults)


# ---------------------------------------------------------------------------
# Load templates from directory
# ---------------------------------------------------------------------------


class TestLoadTemplatesFromDirectory:
    def test_load_two_templates(self, tmp_path):
        """Create a tmp dir with 2 YAML template files; verify load_templates returns 2 TemplateSpec objects."""
        _write_template_yaml(tmp_path / "tmpl_a.yaml", name="template_a")
        _write_template_yaml(tmp_path / "tmpl_b.yaml", name="template_b")

        templates = load_templates(str(tmp_path))
        assert len(templates) == 2
        assert all(isinstance(t, TemplateSpec) for t in templates)
        names = {t.name for t in templates}
        assert "template_a" in names
        assert "template_b" in names

    def test_load_empty_directory(self, tmp_path):
        """An empty directory returns an empty list."""
        templates = load_templates(str(tmp_path))
        assert templates == []

    def test_load_nonexistent_directory_raises(self, tmp_path):
        """A nonexistent directory raises FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            load_templates(str(tmp_path / "nonexistent"))

    def test_malformed_yaml_raises(self, tmp_path):
        """A file with broken YAML raises an error (not silently skipped)."""
        bad_file = tmp_path / "broken.yaml"
        bad_file.write_text("{{not valid yaml: [")

        with pytest.raises((ValueError, KeyError, yaml.YAMLError)):
            load_templates(str(tmp_path))


# ---------------------------------------------------------------------------
# Render template with profile context
# ---------------------------------------------------------------------------


class TestRenderTemplate:
    def test_render_template_with_profile_context(self):
        """render_template() should substitute profile variables."""
        profile = _sample_profile()
        user = profile.users[0]
        template = _sample_template()

        sys_prompt, user_prompt, output_path = render_template(template, profile, user)

        assert "jchen" in sys_prompt
        assert "home/jchen/.bash_history" == output_path

    def test_render_template_with_missing_variable_raises(self):
        """StrictUndefined raises on undefined var."""
        profile = _sample_profile()
        user = profile.users[0]
        template = _sample_template(
            system_prompt="Hello {{ nonexistent_variable }}",
        )

        with pytest.raises(UndefinedError):
            render_template(template, profile, user)

    def test_render_output_path_with_user_variable(self):
        """'home/{{ user.username }}/.bash_history' renders to 'home/jchen/.bash_history'."""
        profile = _sample_profile()
        user = profile.users[0]
        template = _sample_template(output_path="home/{{ user.username }}/.bash_history")

        _, _, rendered_path = render_template(template, profile, user)
        assert rendered_path == "home/jchen/.bash_history"
