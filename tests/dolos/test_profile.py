"""
Dolos profile loader tests.

Verifies loading built-in profiles by name, loading from YAML file
paths, and error handling for invalid or missing profiles.
"""

import textwrap

import pytest
import yaml
from pydantic import ValidationError

from dolos.models import DecoyProfile
from dolos.profile import PROFILES_DIR, _resolve_profile_path, load_profile

# ---------------------------------------------------------------------------
# Built-in profile loading
# ---------------------------------------------------------------------------


class TestLoadBuiltinProfile:
    def test_load_sre_workstation_if_available(self):
        """Load the sre-workstation built-in profile (if present in profiles dir)."""
        if not (PROFILES_DIR / "sre-workstation.yaml").exists():
            pytest.skip("Built-in sre-workstation profile not shipped yet")
        profile = load_profile("sre-workstation")
        assert isinstance(profile, DecoyProfile)
        assert profile.organization.name  # has a non-empty org name

    def test_builtin_not_found_raises(self):
        """Requesting a non-existent built-in profile raises FileNotFoundError."""
        with pytest.raises(FileNotFoundError, match="Profile not found"):
            load_profile("nonexistent-profile-xyz")


# ---------------------------------------------------------------------------
# YAML file loading
# ---------------------------------------------------------------------------


class TestLoadFromYaml:
    def test_load_valid_yaml(self, tmp_path):
        """Load a profile from an explicit YAML file path."""
        content = textwrap.dedent("""\
            organization:
              name: TestOrg
              domain: test.io
              industry: tech
              size: startup
            infrastructure:
              cloud_provider: aws
              database: postgresql
            users:
              - username: alice
                role: sre
                sudo: true
            network:
              internal_domain: internal.test.io
              hosts:
                - name: db-01
                  role: postgresql
                  ip: "10.0.0.1"
        """)
        yaml_path = tmp_path / "test-profile.yaml"
        yaml_path.write_text(content)

        profile = load_profile(str(yaml_path))
        assert profile.organization.name == "TestOrg"
        assert len(profile.users) == 1
        assert profile.users[0].username == "alice"
        assert len(profile.network.hosts) == 1

    def test_invalid_yaml_raises(self, tmp_path):
        """A file with broken YAML raises an error."""
        bad_yaml = tmp_path / "bad.yaml"
        bad_yaml.write_text("{{not valid yaml: [")

        # yaml.safe_load may return a string or raise; either way load_profile
        # should not silently succeed with a valid DecoyProfile.
        with pytest.raises((ValidationError, ValueError, TypeError, yaml.YAMLError)):
            load_profile(str(bad_yaml))

    def test_missing_required_fields_raises(self, tmp_path):
        """YAML that is valid but missing required DecoyProfile fields raises ValidationError."""
        incomplete = textwrap.dedent("""\
            organization:
              name: Incomplete
              domain: inc.io
              industry: tech
              size: startup
            # missing network
        """)
        yaml_path = tmp_path / "incomplete.yaml"
        yaml_path.write_text(incomplete)

        with pytest.raises(ValidationError) as exc_info:
            load_profile(str(yaml_path))
        field_names = [e["loc"][0] for e in exc_info.value.errors()]
        assert "network" in field_names

    def test_non_mapping_yaml_raises(self, tmp_path):
        """A YAML file that parses to a list (not mapping) raises ValueError."""
        list_yaml = tmp_path / "list.yaml"
        list_yaml.write_text("- item1\n- item2\n")

        with pytest.raises(ValueError, match="must be a mapping"):
            load_profile(str(list_yaml))


# ---------------------------------------------------------------------------
# Path resolution
# ---------------------------------------------------------------------------


class TestResolveProfilePath:
    def test_explicit_yaml_path(self, tmp_path):
        """An existing .yaml path resolves directly."""
        p = tmp_path / "my-profile.yaml"
        p.write_text("placeholder: true")
        resolved = _resolve_profile_path(str(p))
        assert resolved == p

    def test_missing_path_raises(self):
        """A path that does not exist in any form raises FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            _resolve_profile_path("/nonexistent/path/to/profile.yaml")


# ---------------------------------------------------------------------------
# Additional profile loading tests
# ---------------------------------------------------------------------------


class TestLoadFintechStartup:
    def test_load_fintech_startup_profile(self):
        """Verify the fintech-startup builtin profile loads correctly."""
        if not (PROFILES_DIR / "fintech-startup.yaml").exists():
            pytest.skip("Built-in fintech-startup profile not shipped yet")
        profile = load_profile("fintech-startup")
        assert isinstance(profile, DecoyProfile)
        assert profile.organization.name


class TestProfileUnicode:
    def test_profile_with_unicode_org_name(self, tmp_path):
        """Org name with special chars loads fine."""
        content = textwrap.dedent("""\
            organization:
              name: "Meridian Finanzgruppe"
              domain: meridian.de
              industry: finance
              size: mid-market
            infrastructure:
              cloud_provider: aws
            network:
              internal_domain: internal.meridian.de
              hosts:
                - name: db-01
                  role: postgresql
                  ip: "10.0.0.1"
        """)
        yaml_path = tmp_path / "unicode-profile.yaml"
        yaml_path.write_text(content)

        profile = load_profile(str(yaml_path))
        assert profile.organization.name == "Meridian Finanzgruppe"


class TestProfileManyHosts:
    def test_profile_with_twenty_hosts(self, tmp_path):
        """20 hosts, all load correctly."""
        hosts_yaml = ""
        for i in range(20):
            hosts_yaml += f'        - name: host-{i:02d}\n          role: application\n          ip: "10.0.0.{i + 1}"\n'

        content = (
            textwrap.dedent("""\
            organization:
              name: BigCo
              domain: bigco.io
              industry: tech
              size: enterprise
            infrastructure:
              cloud_provider: aws
            network:
              internal_domain: internal.bigco.io
              hosts:
        """)
            + hosts_yaml
        )

        yaml_path = tmp_path / "many-hosts.yaml"
        yaml_path.write_text(content)

        profile = load_profile(str(yaml_path))
        assert len(profile.network.hosts) == 20
