"""Tests for deception mesh breadcrumb weaving."""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from lib.mesh.breadcrumbs import Breadcrumb, BreadcrumbWeaver, DecoyProfile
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
            name="mysql-decoy-01",
            service_type="mysql",
            hostname="db-prod-01",
            ip="10.0.3.12",
            port=3306,
            tier=1,
        ),
    ]


PROFILE = DecoyProfile(
    organization="Meridian Financial",
    domain="internal.meridianft.io",
    usernames=["deploy", "jchen", "mkovacs"],
)


class TestBreadcrumbWeaver:
    def test_three_decoy_fleet_produces_breadcrumbs(self):
        weaver = BreadcrumbWeaver(min_refs_per_decoy=1, max_refs_per_decoy=2)
        crumbs = weaver.weave(_fleet(), PROFILE)
        assert len(crumbs) >= 3
        for c in crumbs:
            assert isinstance(c, Breadcrumb)
            assert c.target_decoy != c.references_decoy

    def test_every_decoy_has_at_least_one_breadcrumb(self):
        weaver = BreadcrumbWeaver(min_refs_per_decoy=1, max_refs_per_decoy=2)
        crumbs = weaver.weave(_fleet(), PROFILE)
        targets = {c.target_decoy for c in crumbs}
        for decoy in _fleet():
            assert decoy.name in targets

    def test_single_decoy_produces_no_breadcrumbs(self):
        weaver = BreadcrumbWeaver()
        crumbs = weaver.weave([_fleet()[0]], PROFILE)
        assert crumbs == []

    def test_empty_fleet_produces_no_breadcrumbs(self):
        weaver = BreadcrumbWeaver()
        assert weaver.weave([], PROFILE) == []

    def test_breadcrumbs_are_honeytokens(self):
        weaver = BreadcrumbWeaver(min_refs_per_decoy=1, max_refs_per_decoy=1)
        crumbs = weaver.weave(_fleet(), PROFILE)
        for c in crumbs:
            assert c.is_honeytoken is True

    def test_default_profile_used_when_none(self):
        weaver = BreadcrumbWeaver(min_refs_per_decoy=1, max_refs_per_decoy=1)
        crumbs = weaver.weave(_fleet())
        assert len(crumbs) >= 3

    def test_ssh_config_content(self):
        weaver = BreadcrumbWeaver(min_refs_per_decoy=1, max_refs_per_decoy=3)
        crumbs = weaver.weave(_fleet(), PROFILE)
        ssh_configs = [c for c in crumbs if c.artifact_type == "ssh_config"]
        for sc in ssh_configs:
            assert "Host " in sc.content
            assert "HostName " in sc.content

    def test_env_file_content_for_mysql(self):
        fleet = _fleet()
        weaver = BreadcrumbWeaver(min_refs_per_decoy=2, max_refs_per_decoy=3)
        crumbs = weaver.weave(fleet, PROFILE)
        env_crumbs = [c for c in crumbs if c.artifact_type == "env_file" and c.references_decoy == "mysql-decoy-01"]
        for ec in env_crumbs:
            assert "db-prod-01" in ec.content
            assert "DATABASE_URL" in ec.content or "SERVICE_URL" in ec.content

    def test_hosts_entry_format(self):
        weaver = BreadcrumbWeaver(min_refs_per_decoy=1, max_refs_per_decoy=3)
        crumbs = weaver.weave(_fleet(), PROFILE)
        hosts = [c for c in crumbs if c.artifact_type == "hosts_entry"]
        for h in hosts:
            parts = h.content.split()
            assert len(parts) >= 2

    def test_breadcrumb_roundtrip(self):
        b = Breadcrumb(
            target_decoy="ssh-decoy-01",
            artifact_type="ssh_config",
            content="Host webapp\n    HostName 10.0.2.8\n",
            references_decoy="http-decoy-01",
            is_honeytoken=True,
        )
        d = b.to_dict()
        restored = Breadcrumb.from_dict(d)
        assert restored.target_decoy == b.target_decoy
        assert restored.content == b.content
        assert restored.is_honeytoken == b.is_honeytoken

    def test_known_hosts_content(self):
        weaver = BreadcrumbWeaver(min_refs_per_decoy=2, max_refs_per_decoy=3)
        crumbs = weaver.weave(_fleet(), PROFILE)
        kh = [c for c in crumbs if c.artifact_type == "known_hosts"]
        for k in kh:
            assert "ssh-ed25519" in k.content

    def test_two_decoy_fleet(self):
        fleet = _fleet()[:2]
        weaver = BreadcrumbWeaver(min_refs_per_decoy=1, max_refs_per_decoy=1)
        crumbs = weaver.weave(fleet, PROFILE)
        assert len(crumbs) >= 2
        targets = {c.target_decoy for c in crumbs}
        assert len(targets) == 2

    def test_cross_reference_graph_connectivity(self):
        weaver = BreadcrumbWeaver(min_refs_per_decoy=1, max_refs_per_decoy=2)
        crumbs = weaver.weave(_fleet(), PROFILE)
        referenced = {c.references_decoy for c in crumbs}
        assert len(referenced) >= 2
