import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dolos.models import DecoyProfile
from dolos.profile import PROFILES_DIR, load_profile

ALL_PROFILES = [
    "sre-workstation",
    "fintech-startup",
    "defense-contractor",
    "healthcare-org",
    "government-agency",
    "cloud-startup",
    "critical-infrastructure",
]


class TestAllProfilesLoad:
    @pytest.mark.parametrize("name", ALL_PROFILES)
    def test_profile_loads(self, name):
        profile = load_profile(name)
        assert isinstance(profile, DecoyProfile)

    @pytest.mark.parametrize("name", ALL_PROFILES)
    def test_profile_has_org_name(self, name):
        profile = load_profile(name)
        assert profile.organization.name
        assert profile.organization.domain
        assert profile.organization.industry

    @pytest.mark.parametrize("name", ALL_PROFILES)
    def test_profile_has_users(self, name):
        profile = load_profile(name)
        assert len(profile.users) >= 2

    @pytest.mark.parametrize("name", ALL_PROFILES)
    def test_profile_has_hosts(self, name):
        profile = load_profile(name)
        assert len(profile.network.hosts) >= 3

    @pytest.mark.parametrize("name", ALL_PROFILES)
    def test_profile_has_directives(self, name):
        profile = load_profile(name)
        assert len(profile.content_directives) >= 2

    @pytest.mark.parametrize("name", ALL_PROFILES)
    def test_host_names_unique(self, name):
        profile = load_profile(name)
        names = [h.name for h in profile.network.hosts]
        assert len(names) == len(set(names))

    @pytest.mark.parametrize("name", ALL_PROFILES)
    def test_host_ips_unique(self, name):
        profile = load_profile(name)
        ips = [h.ip for h in profile.network.hosts]
        assert len(ips) == len(set(ips))

    @pytest.mark.parametrize("name", ALL_PROFILES)
    def test_usernames_unique(self, name):
        profile = load_profile(name)
        usernames = [u.username for u in profile.users]
        assert len(usernames) == len(set(usernames))


class TestProfileYamlFilesExist:
    @pytest.mark.parametrize("name", ALL_PROFILES)
    def test_yaml_exists(self, name):
        path = PROFILES_DIR / f"{name}.yaml"
        assert path.exists(), f"Profile YAML not found: {path}"


class TestSpecificProfiles:
    def test_defense_contractor_has_govcloud(self):
        p = load_profile("defense-contractor")
        assert "govcloud" in p.infrastructure.cloud_provider.lower()

    def test_healthcare_uses_azure(self):
        p = load_profile("healthcare-org")
        assert p.infrastructure.cloud_provider == "azure"

    def test_government_uses_oracle(self):
        p = load_profile("government-agency")
        assert p.infrastructure.database == "oracle"

    def test_cloud_startup_uses_gcp(self):
        p = load_profile("cloud-startup")
        assert p.infrastructure.cloud_provider == "gcp"

    def test_critical_infra_is_onprem(self):
        p = load_profile("critical-infrastructure")
        assert p.infrastructure.cloud_provider == "on-prem"
        assert p.infrastructure.kubernetes is False

    def test_critical_infra_uses_historian(self):
        p = load_profile("critical-infrastructure")
        assert "historian" in p.infrastructure.database.lower()
