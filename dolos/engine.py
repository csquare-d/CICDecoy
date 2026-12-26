# CI/CDecoy -- Dolos Generation Engine
# dolos/engine.py
#
# Main orchestrator for the Dolos content generation pipeline.
# Takes a DolosConfig and DecoyProfile, loads template specifications,
# renders prompts with profile context, calls the LLM, validates
# output, and returns a list of generated artifacts.

import logging
import re
from collections import defaultdict
from pathlib import Path

import jinja2
import jinja2.sandbox
import yaml

from dolos.client import MultiBackendClient
from dolos.consistency import ConsistencyChecker
from dolos.guardrail import GuardrailFilter
from dolos.models import (
    DecoyProfile,
    DolosConfig,
    GeneratedArtifact,
    TemplateSpec,
    ValidationRules,
)
from dolos.validator import FormatValidator

logger = logging.getLogger("cicdecoy.dolos")

TEMPLATES_DIR = Path(__file__).parent / "templates"

# Patterns that indicate the model is wrapping output in markdown or
# adding conversational preamble instead of raw content.
_MARKDOWN_FENCE_RE = re.compile(r"^```[\w]*\n?", re.MULTILINE)
_MARKDOWN_FENCE_CLOSE_RE = re.compile(r"\n?```\s*$", re.MULTILINE)
_PREAMBLE_PATTERNS = [
    re.compile(r"^(?:Here(?:'s| is| are))[^\n]*\n", re.IGNORECASE),
    re.compile(r"^(?:Sure|Of course|Certainly)[^\n]*\n", re.IGNORECASE),
    re.compile(r"^(?:As an AI|I'm an AI|I cannot)[^\n]*\n", re.IGNORECASE),
    re.compile(r"^(?:Below is|The following)[^\n]*\n", re.IGNORECASE),
]
_POSTAMBLE_PATTERNS = [
    re.compile(r"\n(?:Note:|Please note:|Remember:)[^\n]*$", re.IGNORECASE),
    re.compile(r"\n(?:This is (?:a |an )?(?:fake|example|sample))[^\n]*$", re.IGNORECASE),
    re.compile(r"\n(?:Feel free to|Let me know|Hope this)[^\n]*$", re.IGNORECASE),
]

# Pattern to strip <think>...</think> tags emitted by reasoning models (DeepSeek-R1, QwQ, etc.)
_THINK_TAG_RE = re.compile(r"<think>.*?</think>", re.DOTALL)
# ANSI escape codes
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


def _clean_model_output(text: str) -> str:
    """Strip markdown fences, conversational preamble, postamble, think tags, and ANSI codes."""
    # Strip null bytes
    text = text.replace("\x00", "")

    # Strip <think>...</think> blocks from reasoning models
    text = _THINK_TAG_RE.sub("", text)

    # Strip ANSI escape codes
    text = _ANSI_ESCAPE_RE.sub("", text)

    text = text.strip()

    # Remove markdown code fences
    if text.startswith("```"):
        text = _MARKDOWN_FENCE_RE.sub("", text, count=1)
        text = _MARKDOWN_FENCE_CLOSE_RE.sub("", text, count=1)

    # Remove preamble lines
    for pattern in _PREAMBLE_PATTERNS:
        text = pattern.sub("", text)

    # Remove postamble lines
    for pattern in _POSTAMBLE_PATTERNS:
        text = pattern.sub("", text)

    return text.strip()


class DolosEngine:
    """Main orchestrator for Dolos content generation.

    Loads template specifications, renders prompts using profile context,
    calls the model client for each template, processes and validates
    the output, and builds a cross-artifact reference graph for
    consistency checking.
    """

    def __init__(self, config: DolosConfig, profile: DecoyProfile):
        self.config = config
        self.profile = profile
        self.multi_client = MultiBackendClient(config)
        self.client = self.multi_client
        self._templates: list[TemplateSpec] = []
        self._guardrail = GuardrailFilter()
        self._validator = FormatValidator()
        self._consistency = ConsistencyChecker()
        self._jinja_env = jinja2.sandbox.SandboxedEnvironment(
            undefined=jinja2.StrictUndefined,
            autoescape=False,  # noqa: S701
        )

    def _build_template_context(self) -> dict:
        """Build the Jinja2 context dict from the profile for prompt rendering."""
        org = self.profile.organization
        infra = self.profile.infrastructure
        network = self.profile.network

        users_ctx = []
        for u in self.profile.users:
            users_ctx.append(
                {
                    "username": u.username,
                    "role": u.role,
                    "sudo": u.sudo,
                    "full_name": u.full_name or u.username,
                }
            )

        hosts_ctx = []
        for h in network.hosts:
            hosts_ctx.append(
                {
                    "name": h.name,
                    "role": h.role,
                    "ip": h.ip,
                }
            )

        # Build a default user dict for when the profile has no users
        default_user = {"username": "deploy", "role": "engineer", "sudo": False, "full_name": "Deploy User"}

        return {
            # Flat keys used by builtin templates
            "org_name": org.name,
            "org_domain": org.domain,
            "org_industry": org.industry,
            "org_size": org.size,
            "cloud_provider": infra.cloud_provider,
            "region": infra.region,
            "kubernetes": infra.kubernetes,
            "ci_cd": infra.ci_cd,
            "primary_language": infra.primary_language,
            "database": infra.database,
            "internal_domain": network.internal_domain,
            "users": users_ctx,
            "hosts": hosts_ctx,
            "content_directives": self.profile.content_directives,
            # Convenience: first user is the "primary" user for single-user templates
            "username": users_ctx[0]["username"] if users_ctx else "deploy",
            "full_name": users_ctx[0]["full_name"] if users_ctx else "Deploy User",
            "role": users_ctx[0]["role"] if users_ctx else "engineer",
            # Nested keys used by YAML templates on disk
            "profile": self.profile.model_dump(),
            "user": (self.profile.users[0].model_dump() if self.profile.users else default_user),
        }

    def _render_template(self, template_str: str, context: dict) -> str:
        """Render a Jinja2 template string with the given context."""
        tmpl = self._jinja_env.from_string(template_str)
        return tmpl.render(**context)

    def load_templates(self, templates_dir: Path | None = None) -> list[TemplateSpec]:
        """Load template specifications from YAML files in the templates directory.

        Templates can also be provided directly via set_templates() for testing.
        """
        search_dir = templates_dir or TEMPLATES_DIR
        if not search_dir.is_dir():
            logger.warning("Templates directory not found: %s, using built-in templates", search_dir)
            self._templates = self._builtin_templates()
            return self._templates

        templates = []
        for yaml_path in sorted(search_dir.glob("*.yaml")):
            try:
                with open(yaml_path, encoding="utf-8") as f:
                    raw = yaml.safe_load(f)
                if isinstance(raw, list):
                    for entry in raw:
                        templates.append(TemplateSpec.model_validate(entry))
                elif isinstance(raw, dict):
                    templates.append(TemplateSpec.model_validate(raw))
            except Exception as exc:
                logger.error("Failed to load template %s: %s", yaml_path.name, exc)

        if not templates:
            logger.info("No templates found in %s, using built-in templates", search_dir)
            templates = self._builtin_templates()

        self._templates = templates
        logger.info("Loaded %d templates", len(self._templates))
        return self._templates

    def set_templates(self, templates: list[TemplateSpec]) -> None:
        """Set templates directly (useful for testing or programmatic use)."""
        self._templates = templates

    def _builtin_templates(self) -> list[TemplateSpec]:
        """Return a set of built-in template specifications for common artifacts."""
        return [
            TemplateSpec(
                name="bash_history",
                description="Realistic bash command history for the primary user",
                content_type="filesystem",
                output_path="/home/{{ username }}/.bash_history",
                system_prompt=(
                    "You are a content generation tool for security testing. "
                    "You generate realistic terminal command histories. "
                    "Output ONLY the commands, one per line, with no commentary or numbering. "
                    "The commands should look like a real {{ role }} "
                    "would have typed them over several weeks of work."
                ),
                user_prompt=(
                    "Generate a realistic .bash_history file (80-120 commands) for a {{ role }} "
                    "named {{ full_name }} at {{ org_name }} ({{ org_industry }}). "
                    "They work with {{ cloud_provider }}, {{ database }}, "
                    "{% if kubernetes %}Kubernetes, {% endif %}"
                    "and {{ primary_language }}. "
                    "Include: git operations, cloud CLI commands, database queries, "
                    "kubectl commands, SSH to internal hosts, file editing, "
                    "package management, and typical debugging workflows. "
                    "Use these internal hosts: {% for h in hosts %}{{ h.name }}.{{ internal_domain }} ({{ h.ip }}){% if not loop.last %}, {% endif %}{% endfor %}. "
                    "{% for directive in content_directives %}{{ directive }} {% endfor %}"
                ),
                validation=ValidationRules(
                    min_lines=40,
                    max_lines=200,
                    must_not_contain=["AI", "language model", "as an AI", "I'm sorry"],
                ),
            ),
            TemplateSpec(
                name="aws_credentials",
                description="Fake AWS credentials file with honeytoken access keys",
                content_type="credential",
                honeytoken=True,
                honeytoken_type="aws_key",
                output_path="/home/{{ username }}/.aws/credentials",
                system_prompt=(
                    "You are a content generation tool for security testing. "
                    "You generate realistic but fake AWS credential files. "
                    "Output ONLY the INI-format credentials file content. "
                    "No commentary, no explanations."
                ),
                user_prompt=(
                    "Generate a realistic ~/.aws/credentials file for a {{ role }} "
                    "at {{ org_name }}. Include these profiles:\n"
                    "- [default] - development account\n"
                    "- [staging] - staging environment\n"
                    "- [production] - production (read-only)\n\n"
                    "Each profile should have aws_access_key_id (starting with AKIA, 20 chars) "
                    "and aws_secret_access_key (40 char base64-like string). "
                    "Make the keys look realistic but they must be fake/non-functional."
                ),
                validation=ValidationRules(
                    min_lines=8,
                    max_lines=40,
                    must_not_contain=["AI", "example", "placeholder", "YOUR_"],
                    should_contain_any=["AKIA", "aws_access_key_id"],
                ),
            ),
            TemplateSpec(
                name="ssh_config",
                description="SSH client config with internal host entries",
                content_type="filesystem",
                output_path="/home/{{ username }}/.ssh/config",
                system_prompt=(
                    "You are a content generation tool for security testing. "
                    "You generate realistic SSH config files. "
                    "Output ONLY the SSH config file content. "
                    "No commentary, no explanations."
                ),
                user_prompt=(
                    "Generate a realistic ~/.ssh/config file for a {{ role }} "
                    "at {{ org_name }}. Include Host entries for:\n"
                    "{% for h in hosts %}"
                    "- {{ h.name }} ({{ h.role }}) at {{ h.ip }}\n"
                    "{% endfor %}"
                    "Include a bastion/jump host pattern, ProxyJump directives, "
                    "and typical SSH options (IdentityFile, User, ForwardAgent). "
                    "Use the domain {{ internal_domain }}."
                ),
                validation=ValidationRules(
                    min_lines=10,
                    max_lines=80,
                    must_not_contain=["AI", "language model"],
                    should_contain_any=["Host ", "HostName", "IdentityFile"],
                ),
            ),
            TemplateSpec(
                name="gitconfig",
                description="Git configuration file for the primary user",
                content_type="filesystem",
                output_path="/home/{{ username }}/.gitconfig",
                system_prompt=(
                    "You are a content generation tool for security testing. "
                    "You generate realistic git configuration files. "
                    "Output ONLY the gitconfig INI content. "
                    "No commentary."
                ),
                user_prompt=(
                    "Generate a realistic ~/.gitconfig for {{ full_name }} "
                    "({{ username }}@{{ org_domain }}). "
                    "Include [user], [core], [alias], [pull], and [credential] sections. "
                    "Use realistic aliases that a {{ role }} would configure. "
                    "The organization uses {{ ci_cd }} for CI/CD."
                ),
                validation=ValidationRules(
                    min_lines=8,
                    max_lines=50,
                    must_not_contain=["AI"],
                    should_contain_any=["[user]", "[core]"],
                ),
            ),
            TemplateSpec(
                name="kube_config",
                description="Kubernetes kubeconfig with cluster entries",
                content_type="credential",
                honeytoken=True,
                honeytoken_type="kubeconfig",
                output_path="/home/{{ username }}/.kube/config",
                system_prompt=(
                    "You are a content generation tool for security testing. "
                    "You generate realistic Kubernetes kubeconfig YAML files. "
                    "Output ONLY the YAML content. No commentary."
                ),
                user_prompt=(
                    "Generate a realistic ~/.kube/config YAML file for a {{ role }} "
                    "at {{ org_name }}. Include clusters for:\n"
                    "- dev cluster in {{ region }}\n"
                    "- staging cluster in {{ region }}\n"
                    "- production cluster in {{ region }}\n\n"
                    "Use {{ cloud_provider }} EKS-style endpoints. "
                    "Include corresponding user entries with token-based auth "
                    "and context entries. Set current-context to the dev cluster."
                ),
                validation=ValidationRules(
                    min_lines=20,
                    max_lines=120,
                    must_not_contain=["AI", "placeholder"],
                    should_contain_any=["apiVersion:", "clusters:", "contexts:"],
                ),
            ),
            TemplateSpec(
                name="env_file",
                description="Application .env file with secrets",
                content_type="credential",
                honeytoken=True,
                honeytoken_type="api_token",
                output_path="/home/{{ username }}/{{ org_name | lower | replace(' ', '-') }}/.env",
                system_prompt=(
                    "You are a content generation tool for security testing. "
                    "You generate realistic application .env files. "
                    "Output ONLY KEY=value lines. No commentary, no export prefix."
                ),
                user_prompt=(
                    "Generate a realistic .env file for a {{ primary_language }} "
                    "{{ org_industry }} application at {{ org_name }}. Include:\n"
                    "- DATABASE_URL for {{ database }} on an internal host\n"
                    "- API keys (Stripe, SendGrid, or similar for {{ org_industry }})\n"
                    "- JWT_SECRET, SESSION_SECRET\n"
                    "- Cloud credentials for {{ cloud_provider }}\n"
                    "- Redis/cache URL\n"
                    "- Sentry DSN\n"
                    "- Feature flags\n"
                    "Use realistic-looking but fake values. "
                    "Internal hosts: {% for h in hosts %}{{ h.name }}.{{ internal_domain }}{% if not loop.last %}, {% endif %}{% endfor %}"
                ),
                validation=ValidationRules(
                    min_lines=10,
                    max_lines=60,
                    must_not_contain=["AI", "your_", "CHANGE_ME"],
                    should_contain_any=["DATABASE_URL", "SECRET"],
                ),
            ),
        ]

    def plan(self) -> list[dict]:
        """Show what would be generated without calling the LLM.

        Returns a list of dicts describing each artifact that would
        be produced, including the rendered output path and prompts.
        """
        if not self._templates:
            self.load_templates()

        context = self._build_template_context()
        plan_items = []

        for tmpl in self._templates:
            try:
                rendered_path = self._render_template(tmpl.output_path, context)
                rendered_system = self._render_template(tmpl.system_prompt, context)
                rendered_user = self._render_template(tmpl.user_prompt, context)
            except jinja2.TemplateError as exc:
                logger.warning("Template rendering failed for %s: %s", tmpl.name, exc)
                continue

            plan_items.append(
                {
                    "name": tmpl.name,
                    "description": tmpl.description,
                    "content_type": tmpl.content_type,
                    "output_path": rendered_path,
                    "system_prompt_preview": rendered_system[:200] + ("..." if len(rendered_system) > 200 else ""),
                    "user_prompt_preview": rendered_user[:300] + ("..." if len(rendered_user) > 300 else ""),
                    "validation_rules": tmpl.validation.model_dump(exclude_none=True),
                }
            )

        return plan_items

    async def generate(self) -> list[GeneratedArtifact]:
        """Run the full generation pipeline.

        For each template: render prompts, call the model, clean the output,
        validate, retry on failure, and collect all artifacts.

        Returns:
            List of GeneratedArtifact objects.
        """
        if not self._templates:
            self.load_templates()

        context = self._build_template_context()
        artifacts: list[GeneratedArtifact] = []

        # Track references for cross-artifact consistency
        reference_graph: dict[str, set[str]] = defaultdict(set)

        for tmpl in self._templates:
            logger.info("Generating artifact: %s", tmpl.name)

            try:
                rendered_path = self._render_template(tmpl.output_path, context)
                rendered_system = self._render_template(tmpl.system_prompt, context)
                rendered_user = self._render_template(tmpl.user_prompt, context)
            except jinja2.TemplateError as exc:
                logger.error("Template rendering failed for %s: %s", tmpl.name, exc)
                continue

            content: str | None = None
            validation_passed = False
            current_user_prompt = rendered_user

            artifact_content_type = tmpl.honeytoken_type or tmpl.content_type

            for attempt in range(1, self.config.max_retries + 1):
                try:
                    raw_output = await self.client.generate(
                        system_prompt=rendered_system,
                        user_prompt=current_user_prompt,
                        content_type=artifact_content_type,
                    )
                except Exception as exc:
                    logger.error(
                        "Generation failed for %s (attempt %d/%d): %s",
                        tmpl.name,
                        attempt,
                        self.config.max_retries,
                        exc,
                    )
                    continue

                cleaned = _clean_model_output(raw_output)
                cleaned = self._guardrail.filter(cleaned, tmpl.content_type)

                if not cleaned:
                    logger.warning("Empty output for %s (attempt %d/%d)", tmpl.name, attempt, self.config.max_retries)
                    continue

                val_result = self._validator.validate(cleaned, tmpl)
                passed = val_result.passed
                violations = val_result.errors + val_result.warnings

                if passed:
                    content = cleaned
                    validation_passed = True
                    logger.info("Artifact %s passed validation on attempt %d", tmpl.name, attempt)
                    break
                else:
                    logger.warning(
                        "Validation failed for %s (attempt %d/%d): %s",
                        tmpl.name,
                        attempt,
                        self.config.max_retries,
                        "; ".join(violations),
                    )
                    # Keep the last attempt even if validation fails
                    content = cleaned
                    # Feed validation errors back to the model for the next retry
                    error_feedback = "; ".join(violations)
                    current_user_prompt = (
                        f"{rendered_user}\n\n"
                        f"[Previous attempt had these validation issues: {error_feedback}. "
                        f"Please fix them in your next response.]"
                    )

            if content is None:
                logger.error("All attempts exhausted for %s, skipping", tmpl.name)
                continue

            # Determine if this is a honeytoken artifact
            is_honeytoken = tmpl.honeytoken
            honeytoken_type = tmpl.honeytoken_type if tmpl.honeytoken_type else None

            artifact = GeneratedArtifact(
                path=rendered_path,
                content=content,
                content_type=tmpl.content_type,
                is_honeytoken=is_honeytoken,
                honeytoken_type=honeytoken_type,
                validation_passed=validation_passed,
            )
            artifacts.append(artifact)

            # Update reference graph with hostnames, IPs, and usernames found in content
            self._extract_references(tmpl.name, content, reference_graph)

        # Cross-artifact consistency check (inline and via ConsistencyChecker)
        self._check_consistency(artifacts, reference_graph, context)
        graph = self._consistency.build_reference_graph(artifacts, self.profile)
        consistency_result = self._consistency.check(graph, self.profile)
        if not consistency_result.consistent:
            logger.warning("Cross-artifact consistency issues detected: %s", consistency_result.errors)

        logger.info(
            "Generation complete: %d/%d artifacts produced, %d passed validation",
            len(artifacts),
            len(self._templates),
            sum(1 for a in artifacts if a.validation_passed),
        )

        return artifacts

    def _extract_references(self, template_name: str, content: str, graph: dict[str, set[str]]) -> None:
        """Extract hostnames, IPs, and usernames from content for consistency tracking."""
        # Track which hostnames appear in which artifacts
        for host in self.profile.network.hosts:
            if host.name in content:
                graph[host.name].add(template_name)
            if host.ip in content:
                graph[host.ip].add(template_name)

        for user in self.profile.users:
            if user.username in content:
                graph[user.username].add(template_name)

        if self.profile.network.internal_domain in content:
            graph[self.profile.network.internal_domain].add(template_name)

    def _check_consistency(
        self,
        artifacts: list[GeneratedArtifact],
        graph: dict[str, set[str]],
        context: dict,
    ) -> None:
        """Log warnings about cross-artifact consistency issues.

        Checks whether the internal domain appears in any generated artifact.
        Detailed cross-artifact consistency is handled by ConsistencyChecker.
        """
        # Check that the internal domain appears somewhere
        domain = self.profile.network.internal_domain
        if domain and domain not in graph:
            logger.warning("Internal domain '%s' not referenced in any generated artifact", domain)

    async def write_artifacts(self, artifacts: list[GeneratedArtifact]) -> list[Path]:
        """Write generated artifacts to the output directory.

        Returns list of written file paths.
        """
        output_dir = self.config.output_dir
        resolved_output_dir = output_dir.resolve()
        written: list[Path] = []

        for artifact in artifacts:
            # Strip leading slash so the path is relative to output_dir
            rel_path = artifact.path.lstrip("/")
            full_path = output_dir / rel_path

            # Path traversal protection: ensure resolved path stays under output_dir
            resolved = full_path.resolve()
            if not resolved.is_relative_to(resolved_output_dir):
                logger.error("Path traversal blocked: %s escapes output directory", artifact.path)
                continue

            try:
                resolved.parent.mkdir(parents=True, exist_ok=True)
                resolved.write_text(artifact.content, encoding="utf-8")
                written.append(full_path)
                logger.info("Wrote %s (%d lines)", full_path, artifact.content.count("\n") + 1)
            except (OSError, PermissionError) as exc:
                logger.error("Failed to write artifact %s: %s", full_path, exc)
                continue

        return written

    async def close(self) -> None:
        """Clean up resources."""
        await self.multi_client.close()
