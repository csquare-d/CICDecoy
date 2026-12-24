# CI/CDecoy -- Dolos Consistency Checker
# dolos/consistency.py
#
# Ensures cross-artifact reference consistency after content generation.
# Builds a reference graph of hostnames, IPs, usernames, domains, and
# service names mentioned across all generated artifacts, then compares
# against the decoy profile to flag inconsistencies and hallucinated
# references.

import logging
import re
from collections import defaultdict

from pydantic import BaseModel, ConfigDict, Field

from dolos.models import DecoyProfile, GeneratedArtifact

logger = logging.getLogger("cicdecoy.dolos.consistency")


class ReferenceGraph(BaseModel):
    """Tracks entity references across generated artifacts.

    Each dict maps an entity value (e.g. a hostname) to the list of
    artifact paths that reference it.
    """

    hostnames: dict[str, list[str]] = Field(default_factory=lambda: defaultdict(list))
    ips: dict[str, list[str]] = Field(default_factory=lambda: defaultdict(list))
    usernames: dict[str, list[str]] = Field(default_factory=lambda: defaultdict(list))
    domains: dict[str, list[str]] = Field(default_factory=lambda: defaultdict(list))
    services: dict[str, list[str]] = Field(default_factory=lambda: defaultdict(list))

    model_config = ConfigDict(arbitrary_types_allowed=True)


class ConsistencyResult(BaseModel):
    """Outcome of a cross-artifact consistency check."""

    consistent: bool = True
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


# -- Extraction patterns --

# IPv4 address (not inside a longer number sequence)
_IP_PATTERN = re.compile(r"(?<!\d)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?!\d)")

# ssh user@host, scp user@host:path
_SSH_USER_HOST = re.compile(r"(?:ssh|scp|rsync)\s+(?:-\S+\s+)*(\w[\w.-]*?)@([\w.-]+)")

# Host directive in ssh config
_SSH_CONFIG_HOST = re.compile(r"^\s*Host\s+(\S+)", re.MULTILINE)

# HostName directive in ssh config
_SSH_CONFIG_HOSTNAME = re.compile(r"^\s*HostName\s+(\S+)", re.MULTILINE)

# User directive in ssh config
_SSH_CONFIG_USER = re.compile(r"^\s*User\s+(\S+)", re.MULTILINE)

# hostname:port patterns (e.g. db-primary.internal:5432)
_HOST_PORT = re.compile(r"([\w][\w.-]+):(\d{2,5})(?!\.)(?!\d)")

# Domain-like patterns (word.word.tld, at least two dots or known TLDs)
_DOMAIN = re.compile(r"\b([\w-]+\.(?:[\w-]+\.)*(?:com|net|org|io|dev|internal|local|corp|example|cloud))\b")

# Simple username extraction from common patterns
_USER_PATTERNS = [
    re.compile(r"^\s*User\s+(\S+)", re.MULTILINE),  # SSH config
    re.compile(r"(?:su|sudo\s+-u)\s+(\w+)"),  # su / sudo -u
    re.compile(r"/home/(\w+)"),  # home directory paths
    re.compile(r"(?:chown|chgrp)\s+(\w+)"),  # ownership commands
    re.compile(r"(?:useradd|userdel|usermod)\s+.*?(\w+)\s*$", re.MULTILINE),  # user management
]

# Service/database name patterns
_SERVICE_PATTERNS = [
    re.compile(r"(?:database|dbname|db_name)\s*[=:]\s*['\"]?(\w+)", re.IGNORECASE),
    re.compile(r"(?:cluster|cluster-name|cluster_name)\s*[=:]\s*['\"]?(\w+)", re.IGNORECASE),
    re.compile(r"(?:service|service-name|service_name)\s*[=:]\s*['\"]?(\w+)", re.IGNORECASE),
]

# Common generic hostnames/words to ignore (not meaningful references)
_IGNORE_HOSTNAMES = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "example.com",
        "example.org",
        "example.net",
        "stdin",
        "stdout",
        "stderr",
    }
)

_IGNORE_USERNAMES = frozenset(
    {
        "root",
        "nobody",
        "www-data",
        "daemon",
        "bin",
        "sys",
        "mail",
        "man",
        "lp",
        "news",
        "uucp",
        "proxy",
        "sshd",
        "ntp",
        "messagebus",
        "systemd-network",
        "systemd-resolve",
        "systemd-timesync",
    }
)


class ConsistencyChecker:
    """
    Checks cross-artifact reference consistency.

    After all artifacts are generated, builds a reference graph
    of entities (hostnames, IPs, usernames, domains, services) and
    compares them against the decoy profile to detect inconsistencies
    and hallucinated references.
    """

    def build_reference_graph(
        self,
        artifacts: list[GeneratedArtifact],
        profile: DecoyProfile,
    ) -> ReferenceGraph:
        """Extract all entity references from generated artifacts.

        Args:
            artifacts: List of generated artifacts to scan.
            profile: The decoy profile (used for context, not for
                     comparison -- that happens in check()).

        Returns:
            ReferenceGraph with all discovered references.
        """
        graph = ReferenceGraph()

        for artifact in artifacts:
            path = artifact.path
            content = artifact.content

            self._extract_hostnames(content, path, graph)
            self._extract_ips(content, path, graph)
            self._extract_usernames(content, path, graph)
            self._extract_domains(content, path, graph)
            self._extract_services(content, path, graph)

        return graph

    def check(self, graph: ReferenceGraph, profile: DecoyProfile) -> ConsistencyResult:
        """Check the reference graph against the decoy profile.

        Flags two categories of issues:
        - Inconsistencies: an entity appears in one artifact but is
          missing from related artifacts where it should appear.
        - Unknown references: an entity that is not defined in the
          profile at all (likely hallucinated by the LLM).

        Args:
            graph: The reference graph built from artifacts.
            profile: The decoy profile to validate against.

        Returns:
            ConsistencyResult with errors and warnings.
        """
        result = ConsistencyResult()

        # Build sets of known entities from the profile
        known_hostnames = {h.name for h in profile.network.hosts}
        known_ips = {h.ip for h in profile.network.hosts}
        known_usernames = {u.username for u in profile.users}
        known_domains = {profile.network.internal_domain, profile.organization.domain}

        # Check hostnames
        for hostname, artifact_paths in graph.hostnames.items():
            if hostname in _IGNORE_HOSTNAMES:
                continue
            if hostname not in known_hostnames:
                # Check if it is a subdomain of a known domain
                is_subdomain = any(hostname.endswith(f".{d}") for d in known_domains if d)
                if is_subdomain:
                    result.warnings.append(
                        f"Hostname '{hostname}' (in {', '.join(artifact_paths)}) is a subdomain "
                        f"of a known domain but not explicitly listed in profile hosts"
                    )
                else:
                    result.warnings.append(
                        f"Unknown hostname '{hostname}' referenced in {', '.join(artifact_paths)} "
                        f"but not defined in profile (known: {sorted(known_hostnames)})"
                    )

        # Check IPs
        for ip, artifact_paths in graph.ips.items():
            if ip in ("127.0.0.1", "0.0.0.0", "255.255.255.255"):
                continue
            if ip not in known_ips:
                # Check if it is in the same subnet as a known IP
                known_subnets = {".".join(k.split(".")[:3]) for k in known_ips}
                ip_subnet = ".".join(ip.split(".")[:3])
                if ip_subnet in known_subnets:
                    result.warnings.append(
                        f"IP '{ip}' (in {', '.join(artifact_paths)}) is in a known subnet "
                        f"but not explicitly listed in profile hosts"
                    )
                else:
                    result.warnings.append(
                        f"Unknown IP '{ip}' referenced in {', '.join(artifact_paths)} but not in profile network"
                    )

        # Check usernames
        for username, artifact_paths in graph.usernames.items():
            if username in _IGNORE_USERNAMES:
                continue
            if username not in known_usernames:
                result.warnings.append(
                    f"Unknown username '{username}' referenced in {', '.join(artifact_paths)} "
                    f"but not defined in profile users (known: {sorted(known_usernames)})"
                )

        # Check cross-artifact hostname consistency
        # If a hostname appears in bash_history, it should ideally also appear
        # in ssh config or /etc/hosts (if those artifacts exist)
        ssh_config_artifacts = [p for p in self._paths_matching(graph, "ssh") if "config" in p.lower()]
        if ssh_config_artifacts:
            ssh_config_hostnames: set[str] = set()
            for hostname, paths in graph.hostnames.items():
                if any(p in ssh_config_artifacts for p in paths):
                    ssh_config_hostnames.add(hostname)

            for hostname, paths in graph.hostnames.items():
                if hostname in _IGNORE_HOSTNAMES or hostname in ssh_config_hostnames:
                    continue
                # Only flag if the hostname appears in a shell history or script
                shell_paths = [p for p in paths if any(x in p.lower() for x in ("history", "bash", "zsh", ".sh"))]
                if shell_paths and hostname in known_hostnames:
                    result.warnings.append(
                        f"Hostname '{hostname}' used in {', '.join(shell_paths)} "
                        f"but not found in SSH config artifacts ({', '.join(ssh_config_artifacts)})"
                    )

        # Set overall consistency flag
        if result.errors:
            result.consistent = False

        # Promote to error if there are many warnings (indicates systemic issues)
        if len(result.warnings) > 10:
            result.consistent = False
            result.errors.append(
                f"Too many consistency warnings ({len(result.warnings)}), indicating systemic reference inconsistency"
            )

        if not result.consistent:
            logger.warning(
                "Consistency check failed: %d errors, %d warnings",
                len(result.errors),
                len(result.warnings),
            )
        elif result.warnings:
            logger.info(
                "Consistency check passed with %d warnings",
                len(result.warnings),
            )

        return result

    # ------------------------------------------------------------------
    # Entity extraction helpers
    # ------------------------------------------------------------------

    def _extract_hostnames(self, content: str, path: str, graph: ReferenceGraph) -> None:
        """Extract hostnames from SSH patterns, Host directives, and host:port patterns."""
        # ssh user@host
        for match in _SSH_USER_HOST.finditer(content):
            hostname = match.group(2)
            if hostname not in _IGNORE_HOSTNAMES:
                graph.hostnames[hostname].append(path)

        # SSH config Host directives
        for match in _SSH_CONFIG_HOST.finditer(content):
            hostname = match.group(1)
            if hostname != "*" and hostname not in _IGNORE_HOSTNAMES:
                graph.hostnames[hostname].append(path)

        # SSH config HostName directives
        for match in _SSH_CONFIG_HOSTNAME.finditer(content):
            hostname = match.group(1)
            if hostname not in _IGNORE_HOSTNAMES:
                graph.hostnames[hostname].append(path)

        # host:port patterns
        for match in _HOST_PORT.finditer(content):
            hostname = match.group(1)
            # Filter out things that look like time stamps or version numbers
            if not re.match(r"^\d", hostname) and hostname not in _IGNORE_HOSTNAMES:
                graph.hostnames[hostname].append(path)

    def _extract_ips(self, content: str, path: str, graph: ReferenceGraph) -> None:
        """Extract IPv4 addresses from content."""
        for match in _IP_PATTERN.finditer(content):
            ip = match.group(1)
            # Basic validation: each octet 0-255
            octets = ip.split(".")
            if all(0 <= int(o) <= 255 for o in octets):
                graph.ips[ip].append(path)

    def _extract_usernames(self, content: str, path: str, graph: ReferenceGraph) -> None:
        """Extract usernames from common patterns."""
        for pattern in _USER_PATTERNS:
            for match in pattern.finditer(content):
                username = match.group(1)
                if username not in _IGNORE_USERNAMES and len(username) > 1:
                    graph.usernames[username].append(path)

    def _extract_domains(self, content: str, path: str, graph: ReferenceGraph) -> None:
        """Extract domain names from content."""
        for match in _DOMAIN.finditer(content):
            domain = match.group(1).lower()
            if domain not in ("example.com", "example.org", "example.net"):
                graph.domains[domain].append(path)

    def _extract_services(self, content: str, path: str, graph: ReferenceGraph) -> None:
        """Extract service and database names from content."""
        for pattern in _SERVICE_PATTERNS:
            for match in pattern.finditer(content):
                service = match.group(1)
                if len(service) > 1:
                    graph.services[service].append(path)

    def _paths_matching(self, graph: ReferenceGraph, keyword: str) -> list[str]:
        """Return all artifact paths in the graph containing a keyword."""
        all_paths: set[str] = set()
        for entity_dict in (graph.hostnames, graph.ips, graph.usernames, graph.domains, graph.services):
            for paths in entity_dict.values():
                all_paths.update(paths)
        return [p for p in all_paths if keyword.lower() in p.lower()]
