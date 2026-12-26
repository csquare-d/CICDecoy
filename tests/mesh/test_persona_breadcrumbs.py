import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dolos.profile import load_profile
from lib.mesh.breadcrumbs import BreadcrumbWeaver, DecoyProfile, _extract_compat_profile
from lib.mesh.discovery import DecoyInfo


def _fleet():
    return [
        DecoyInfo(
            name="ssh-decoy-01",
            service_type="ssh",
            hostname="bastion-01",
            ip="10.0.1.5",
            port=22,
            tier=2,
        ),
        DecoyInfo(
            name="http-decoy-01",
            service_type="http",
            hostname="webapp-prod-01",
            ip="10.0.2.8",
            port=8080,
            tier=2,
        ),
        DecoyInfo(
            name="db-decoy-01",
            service_type="postgresql",
            hostname="db-prod-01",
            ip="10.0.3.12",
            port=5432,
            tier=1,
        ),
    ]


class TestExtractCompatProfile:
    def test_legacy_profile_passthrough(self):
        legacy = DecoyProfile(organization="TestOrg", domain="test.io", usernames=["alice"])
        result = _extract_compat_profile(legacy)
        assert result is legacy

    def test_dolos_profile_extracts(self):
        dolos = load_profile("fintech-startup")
        result = _extract_compat_profile(dolos)
        assert isinstance(result, DecoyProfile)
        assert result.organization == dolos.organization.name
        assert result.domain == dolos.network.internal_domain
        assert "agarcia" in result.usernames

    def test_dolos_profile_preserves_all_usernames(self):
        dolos = load_profile("sre-workstation")
        result = _extract_compat_profile(dolos)
        for user in dolos.users:
            assert user.username in result.usernames


class TestWeaveWithDolosProfile:
    @pytest.mark.parametrize(
        "profile_name",
        [
            "fintech-startup",
            "sre-workstation",
            "defense-contractor",
            "healthcare-org",
            "cloud-startup",
        ],
    )
    def test_weave_produces_breadcrumbs(self, profile_name):
        dolos = load_profile(profile_name)
        weaver = BreadcrumbWeaver(min_refs_per_decoy=1, max_refs_per_decoy=2)
        crumbs = weaver.weave(_fleet(), dolos)
        assert len(crumbs) >= 3
        for c in crumbs:
            assert c.target_decoy != c.references_decoy

    def test_ssh_config_uses_profile_domain(self):
        dolos = load_profile("fintech-startup")
        weaver = BreadcrumbWeaver(min_refs_per_decoy=2, max_refs_per_decoy=3)
        crumbs = weaver.weave(_fleet(), dolos)
        hosts_entries = [c for c in crumbs if c.artifact_type == "hosts_entry"]
        for h in hosts_entries:
            assert dolos.network.internal_domain in h.content

    def test_ssh_config_uses_profile_usernames(self):
        dolos = load_profile("sre-workstation")
        weaver = BreadcrumbWeaver(min_refs_per_decoy=2, max_refs_per_decoy=3)
        crumbs = weaver.weave(_fleet(), dolos)
        ssh_configs = [c for c in crumbs if c.artifact_type == "ssh_config"]
        profile_usernames = {u.username for u in dolos.users}
        for sc in ssh_configs:
            user_line = [line for line in sc.content.split("\n") if "User " in line]
            if user_line:
                user = user_line[0].strip().split()[-1]
                assert user in profile_usernames

    def test_env_file_uses_profile_db_type(self):
        dolos = load_profile("government-agency")
        weaver = BreadcrumbWeaver(min_refs_per_decoy=2, max_refs_per_decoy=3)
        crumbs = weaver.weave(_fleet(), dolos)
        env_crumbs = [c for c in crumbs if c.artifact_type == "env_file" and c.references_decoy == "db-decoy-01"]
        for ec in env_crumbs:
            assert "oracle://" in ec.content

    def test_every_decoy_gets_breadcrumb(self):
        dolos = load_profile("cloud-startup")
        weaver = BreadcrumbWeaver(min_refs_per_decoy=1, max_refs_per_decoy=2)
        crumbs = weaver.weave(_fleet(), dolos)
        targets = {c.target_decoy for c in crumbs}
        for decoy in _fleet():
            assert decoy.name in targets

    def test_legacy_profile_still_works(self):
        legacy = DecoyProfile(
            organization="OldCo",
            domain="internal.oldco.io",
            usernames=["admin", "deploy"],
        )
        weaver = BreadcrumbWeaver(min_refs_per_decoy=1, max_refs_per_decoy=2)
        crumbs = weaver.weave(_fleet(), legacy)
        assert len(crumbs) >= 3

    def test_none_profile_uses_defaults(self):
        weaver = BreadcrumbWeaver(min_refs_per_decoy=1, max_refs_per_decoy=2)
        crumbs = weaver.weave(_fleet())
        assert len(crumbs) >= 3
