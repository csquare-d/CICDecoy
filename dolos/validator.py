# CI/CDecoy -- Dolos Format Validator
# dolos/validator.py
#
# Validates that LLM-generated content matches the expected format
# defined in the template specification. Runs structural checks
# (JSON/YAML parsing, credential format, line counts) and blocklist
# validation before content is written to disk.

import configparser
import json
import logging
import re

import yaml
from pydantic import BaseModel, Field

from dolos.models import TemplateSpec

logger = logging.getLogger("cicdecoy.dolos.validator")


class ValidationResult(BaseModel):
    """Outcome of a format validation check."""

    passed: bool = True
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class FormatValidator:
    """
    Validates generated content against template specifications.

    Dispatches to format-specific validators based on the template's
    format_check field, then runs generic line-count and blocklist
    checks that apply to all content types.
    """

    _FORMAT_VALIDATORS: dict[str, str] = {
        "aws_key": "_validate_aws_key",
        "ssh_private_key": "_validate_ssh_private_key",
        "json": "_validate_json",
        "yaml": "_validate_yaml",
        "sql": "_validate_sql",
        "kubeconfig": "_validate_kubeconfig",
        "ini": "_validate_ini",
        "crontab": "_validate_crontab",
    }

    def validate(self, content: str, template_spec: TemplateSpec) -> ValidationResult:
        """Validate content against a template specification.

        Runs format-specific validation (if format_check is set), then
        line count checks, blocklist checks, and desired-content checks.

        Args:
            content: The generated content string.
            template_spec: The template spec defining validation rules.

        Returns:
            ValidationResult with pass/fail status, errors, and warnings.
        """
        result = ValidationResult()
        rules = template_spec.validation

        # --- Format-specific validation ---
        format_check = rules.format_check
        if format_check:
            validator_method_name = self._FORMAT_VALIDATORS.get(format_check)
            if validator_method_name is None:
                result.warnings.append(f"Unknown format_check '{format_check}', skipping format validation")
            else:
                validator_method = getattr(self, validator_method_name)
                validator_method(content, result)

        # --- Line count validation ---
        line_count = content.count("\n") + 1 if content else 0

        if rules.min_lines is not None and line_count < rules.min_lines:
            result.passed = False
            result.errors.append(
                f"Content has {line_count} lines, minimum is {rules.min_lines} (content may be a refusal or truncated)"
            )

        if rules.max_lines is not None and line_count > rules.max_lines:
            result.warnings.append(f"Content has {line_count} lines, maximum is {rules.max_lines}; truncating")
            # Truncation is a warning, not a failure -- the content is still usable
            # Caller should truncate based on this warning if desired

        # --- Blocklist validation ---
        for pattern in rules.must_not_contain:
            if re.search(re.escape(pattern), content, re.IGNORECASE):
                result.passed = False
                result.errors.append(f"Content matches blocklist pattern: '{pattern}'")

        # --- Desired content validation ---
        if rules.should_contain_any:
            found_any = False
            for pattern in rules.should_contain_any:
                if re.search(re.escape(pattern), content, re.IGNORECASE):
                    found_any = True
                    break
            if not found_any:
                result.warnings.append(f"Content does not match any desired patterns: {rules.should_contain_any}")

        if not result.passed:
            logger.warning(
                "Validation failed for '%s': %s",
                template_spec.name,
                "; ".join(result.errors),
            )
        elif result.warnings:
            logger.info(
                "Validation passed with warnings for '%s': %s",
                template_spec.name,
                "; ".join(result.warnings),
            )

        return result

    # ------------------------------------------------------------------
    # Format-specific validators
    # ------------------------------------------------------------------

    def _validate_aws_key(self, content: str, result: ValidationResult) -> None:
        """Validate AWS credential format.

        Expects an INI-style credentials file with an AKIA access key ID
        (20 chars) and a 40-character secret access key.
        """
        # Check for access key pattern
        if not re.search(r"AKIA[A-Z0-9]{16}", content):
            result.passed = False
            result.errors.append("AWS access key ID not found (expected AKIA followed by 16 alphanumeric chars)")

        # Check for secret key (40-char base64-ish string)
        if not re.search(r"[A-Za-z0-9/+=]{40}", content):
            result.passed = False
            result.errors.append("AWS secret access key not found (expected 40-character string)")

        # Check for INI credential format markers
        ini_markers = ["[default]", "[profile", "aws_access_key_id", "aws_secret_access_key"]
        has_ini = any(marker.lower() in content.lower() for marker in ini_markers)
        if not has_ini:
            result.passed = False
            result.errors.append(
                "Content does not appear to be in INI credentials format "
                "(missing [default] section or aws_access_key_id/aws_secret_access_key keys)"
            )

    def _validate_ssh_private_key(self, content: str, result: ValidationResult) -> None:
        """Validate SSH private key PEM format.

        Checks for proper PEM header/footer and reasonable content length.
        """
        pem_header = re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", content)
        pem_footer = re.search(r"-----END [A-Z ]*PRIVATE KEY-----", content)

        if not pem_header:
            result.passed = False
            result.errors.append("Missing PEM header (-----BEGIN ... PRIVATE KEY-----)")

        if not pem_footer:
            result.passed = False
            result.errors.append("Missing PEM footer (-----END ... PRIVATE KEY-----)")

        # A reasonable RSA/EC key should be at least a few hundred bytes
        if len(content.strip()) < 200:
            result.passed = False
            result.errors.append(f"SSH key content too short ({len(content.strip())} chars), likely truncated")

    def _validate_json(self, content: str, result: ValidationResult) -> None:
        """Validate that content is parseable JSON."""
        try:
            json.loads(content)
        except json.JSONDecodeError as exc:
            result.passed = False
            result.errors.append(f"Invalid JSON: {exc}")

    def _validate_yaml(self, content: str, result: ValidationResult) -> None:
        """Validate that content is parseable YAML returning a dict or list."""
        try:
            parsed = yaml.safe_load(content)
        except yaml.YAMLError as exc:
            result.passed = False
            result.errors.append(f"Invalid YAML: {exc}")
            return

        if not isinstance(parsed, dict | list):
            result.passed = False
            result.errors.append(
                f"YAML parsed to {type(parsed).__name__}, expected dict or list "
                f"(scalar YAML is not valid structured content)"
            )

    def _validate_sql(self, content: str, result: ValidationResult) -> None:
        """Validate that content contains recognizable SQL statements."""
        sql_keywords = ["CREATE TABLE", "INSERT INTO", "SELECT"]
        content_upper = content.upper()
        found = [kw for kw in sql_keywords if kw in content_upper]

        if not found:
            result.passed = False
            result.errors.append(
                "Content does not contain any recognized SQL statements "
                "(expected at least one of: CREATE TABLE, INSERT INTO, SELECT)"
            )

    def _validate_kubeconfig(self, content: str, result: ValidationResult) -> None:
        """Validate kubeconfig YAML structure.

        Checks for required top-level fields: apiVersion, clusters,
        contexts, users, and current-context.
        """
        try:
            parsed = yaml.safe_load(content)
        except yaml.YAMLError as exc:
            result.passed = False
            result.errors.append(f"Invalid YAML in kubeconfig: {exc}")
            return

        if not isinstance(parsed, dict):
            result.passed = False
            result.errors.append(f"Kubeconfig must be a YAML mapping, got {type(parsed).__name__}")
            return

        required_fields = ["apiVersion", "clusters", "contexts", "users", "current-context"]
        missing = [f for f in required_fields if f not in parsed]
        if missing:
            result.passed = False
            result.errors.append(f"Kubeconfig missing required fields: {missing}")

    def _validate_ini(self, content: str, result: ValidationResult) -> None:
        """Validate that content is parseable as INI format."""
        parser = configparser.ConfigParser()
        try:
            parser.read_string(content)
        except configparser.Error as exc:
            result.passed = False
            result.errors.append(f"Invalid INI format: {exc}")

    def _validate_crontab(self, content: str, result: ValidationResult) -> None:
        """Validate crontab format.

        Each non-empty line must be either a comment (starting with #),
        an environment variable assignment (KEY=value), or a valid cron
        schedule line (5 time fields followed by a command).
        """
        cron_field = r"[*/0-9,\-]+"
        cron_pattern = re.compile(rf"^\s*{cron_field}\s+{cron_field}\s+{cron_field}\s+{cron_field}\s+{cron_field}\s+\S")
        env_pattern = re.compile(r"^\s*[A-Z_][A-Z0-9_]*\s*=")

        invalid_lines: list[str] = []
        for i, line in enumerate(content.split("\n"), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                continue
            if env_pattern.match(stripped):
                continue
            if cron_pattern.match(stripped):
                continue
            invalid_lines.append(f"line {i}: {stripped[:80]}")

        if invalid_lines:
            result.passed = False
            # Report up to 5 invalid lines to avoid huge error messages
            shown = invalid_lines[:5]
            suffix = f" (and {len(invalid_lines) - 5} more)" if len(invalid_lines) > 5 else ""
            result.errors.append(f"Invalid crontab lines: {shown}{suffix}")
