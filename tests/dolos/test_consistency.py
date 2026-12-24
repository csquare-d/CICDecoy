"""
Dolos consistency checker tests.

Verifies cross-artifact reference consistency: hostnames referenced
in generated content must match the profile, and artifacts must not
contradict each other.
"""

from dolos.consistency import (
    ConsistencyChecker,
    ConsistencyResult,
    ReferenceGraph,
)
from dolos.models import (
    DecoyProfile,
    GeneratedArtifact,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_checker = ConsistencyChecker()


def _artifact(path: str, content: str, content_type: str = "filesystem") -> GeneratedArtifact:
    return GeneratedArtifact(
        path=path,
        content=content,
        content_type=content_type,
    )


def check_consistency(artifacts: list[GeneratedArtifact], profile: DecoyProfile) -> ConsistencyResult:
    """Convenience wrapper: build reference graph and run check."""
    graph = _checker.build_reference_graph(artifacts, profile)
    return _checker.check(graph, profile)


def build_reference_graph(artifacts: list[GeneratedArtifact], profile: DecoyProfile) -> ReferenceGraph:
    """Convenience wrapper for the checker's build_reference_graph."""
    return _checker.build_reference_graph(artifacts, profile)


# ---------------------------------------------------------------------------
# Hostname consistency
# ---------------------------------------------------------------------------


class TestHostnameConsistency:
    def test_matching_hostnames_pass(self, sample_profile: DecoyProfile):
        """Artifacts referencing hostnames from the profile pass consistency."""
        artifacts = [
            _artifact(
                "/home/deploy/.bash_history",
                "ssh deploy@prod-db-01\nkubectl get pods\nssh deploy@prod-api-01\n",
            ),
            _artifact(
                "/home/deploy/.ssh/config",
                "Host prod-db-01\n  HostName 10.0.4.12\n  User deploy\n",
            ),
        ]
        result = check_consistency(artifacts, sample_profile)
        assert result.consistent is True
        assert len(result.errors) == 0

    def test_unknown_hostname_warns(self, sample_profile: DecoyProfile):
        """An artifact referencing a hostname NOT in the profile generates a warning."""
        artifacts = [
            _artifact(
                "/home/deploy/.bash_history",
                "ssh deploy@unknown-server-99\nls -la\n",
            ),
        ]
        result = check_consistency(artifacts, sample_profile)
        # Unknown hostnames are warnings (the model may invent plausible hosts)
        assert len(result.warnings) > 0
        assert any("unknown-server-99" in w for w in result.warnings)

    def test_conflicting_hostnames_error(self, sample_profile: DecoyProfile):
        """Conflicting hostname spellings across artifacts generate an error."""
        artifacts = [
            _artifact(
                "/home/deploy/.bash_history",
                "ssh deploy@prod-db-01\n",
            ),
            _artifact(
                "/home/deploy/.ssh/config",
                # Misspelled: 'prod-database-01' instead of 'prod-db-01'
                "Host prod-database-01\n  HostName 10.0.4.12\n  User deploy\n",
            ),
        ]
        result = check_consistency(artifacts, sample_profile)
        # The checker should flag prod-database-01 as unknown or conflicting
        assert len(result.warnings) > 0 or len(result.errors) > 0


# ---------------------------------------------------------------------------
# Reference graph
# ---------------------------------------------------------------------------


class TestReferenceGraph:
    def test_builds_graph_from_artifacts(self, sample_profile: DecoyProfile):
        """build_reference_graph extracts hostnames and IPs from artifacts."""
        artifacts = [
            _artifact(
                "/home/deploy/.bash_history",
                "ssh deploy@prod-db-01\npsql -h 10.0.4.12 -U deploy\n",
            ),
            _artifact(
                "/home/deploy/.ssh/config",
                "Host prod-db-01\n  HostName 10.0.4.12\n\nHost ci-runner-01\n  HostName 10.0.1.30\n",
            ),
        ]
        graph = build_reference_graph(artifacts, sample_profile)

        # Graph should contain the referenced hostnames
        assert "prod-db-01" in graph.hostnames
        assert "ci-runner-01" in graph.hostnames

    def test_empty_artifacts_produces_empty_graph(self, sample_profile: DecoyProfile):
        """An empty artifact list produces an empty reference graph."""
        graph = build_reference_graph([], sample_profile)
        assert len(graph.hostnames) == 0


# ---------------------------------------------------------------------------
# Empty / trivial cases
# ---------------------------------------------------------------------------


class TestEdgeCases:
    def test_empty_artifact_list_passes(self, sample_profile: DecoyProfile):
        """Consistency check on an empty list passes trivially."""
        result = check_consistency([], sample_profile)
        assert result.consistent is True
        assert len(result.errors) == 0
        assert len(result.warnings) == 0

    def test_single_clean_artifact_passes(self, sample_profile: DecoyProfile):
        """A single artifact with only profile-known hostnames passes."""
        artifacts = [
            _artifact(
                "/home/deploy/.bash_history",
                "ls -la\nwhoami\nssh deploy@prod-db-01\n",
            ),
        ]
        result = check_consistency(artifacts, sample_profile)
        assert result.consistent is True


# ---------------------------------------------------------------------------
# IP address extraction
# ---------------------------------------------------------------------------


class TestIPExtraction:
    def test_ip_address_appears_in_graph(self, sample_profile: DecoyProfile):
        """Artifacts mentioning 10.0.4.12 should appear in graph.ips."""
        artifacts = [
            _artifact(
                "/home/deploy/.ssh/config",
                "Host prod-db-01\n  HostName 10.0.4.12\n  User deploy\n",
            ),
        ]
        graph = build_reference_graph(artifacts, sample_profile)
        assert "10.0.4.12" in graph.ips


# ---------------------------------------------------------------------------
# Username extraction from sudo
# ---------------------------------------------------------------------------


class TestUsernameExtraction:
    def test_username_from_sudo(self, sample_profile: DecoyProfile):
        """'sudo -u deploy' should extract 'deploy' username."""
        artifacts = [
            _artifact(
                "/home/jchen/.bash_history",
                "sudo -u deploy /opt/app/restart.sh\nls -la\n",
            ),
        ]
        graph = build_reference_graph(artifacts, sample_profile)
        assert "deploy" in graph.usernames


# ---------------------------------------------------------------------------
# Domain extraction
# ---------------------------------------------------------------------------


class TestDomainExtraction:
    def test_domain_appears_in_graph(self, sample_profile: DecoyProfile):
        """'internal.acme.io' should appear in graph.domains."""
        artifacts = [
            _artifact(
                "/home/deploy/.bash_history",
                "ssh deploy@prod-db-01.internal.acme.io\nping internal.acme.io\n",
            ),
        ]
        graph = build_reference_graph(artifacts, sample_profile)
        assert "internal.acme.io" in graph.domains


# ---------------------------------------------------------------------------
# Large artifact set
# ---------------------------------------------------------------------------


class TestLargeArtifactSet:
    def test_twenty_artifacts_no_crash(self, sample_profile: DecoyProfile):
        """20 artifacts with varied references should not crash."""
        artifacts = []
        for i in range(20):
            content = (
                f"ssh deploy@prod-db-01\n"
                f"ping 10.0.4.12\n"
                f"curl http://prod-api-01:8080/health\n"
                f"echo artifact-{i}\n"
            )
            artifacts.append(_artifact(f"/home/deploy/script-{i}.sh", content))

        graph = build_reference_graph(artifacts, sample_profile)
        result = _checker.check(graph, sample_profile)
        # Should not crash; consistency result should be valid
        assert isinstance(result, ConsistencyResult)


# ---------------------------------------------------------------------------
# Artifact with no references
# ---------------------------------------------------------------------------


class TestNoReferences:
    def test_artifact_with_only_numbers_symbols(self, sample_profile: DecoyProfile):
        """An artifact with only numbers/symbols produces empty graph entries."""
        artifacts = [
            _artifact(
                "/home/deploy/data.txt",
                "12345\n!@#$%\n67890\n",
            ),
        ]
        graph = build_reference_graph(artifacts, sample_profile)
        # Should have no hostnames or usernames from this content
        assert len(graph.hostnames) == 0
        assert len(graph.usernames) == 0
