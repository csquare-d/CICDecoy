"""
Dolos format validator tests.

Tests for content validation rules: AWS key format, SSH private key
structure, JSON/YAML syntax, kubeconfig schema, line counts,
must_not_contain/should_contain_any checks, and SQL validation.
"""

import json
import textwrap

import pytest

from dolos.models import TemplateSpec, ValidationRules
from dolos.validator import FormatValidator, ValidationResult

# ---------------------------------------------------------------------------
# Helpers -- convenience wrappers that delegate to FormatValidator
# ---------------------------------------------------------------------------

_fv = FormatValidator()


def _make_template(format_check: str = "", **extra_rules) -> TemplateSpec:
    """Build a minimal TemplateSpec with the given validation rules."""
    rules = ValidationRules(format_check=format_check, **extra_rules)
    return TemplateSpec(
        name="test",
        description="test",
        content_type="filesystem",
        output_path="test",
        system_prompt="test",
        user_prompt="test",
        validation=rules,
    )


def validate_aws_key(content: str) -> ValidationResult:
    return _fv.validate(content, _make_template(format_check="aws_key"))


def validate_ssh_private_key(content: str) -> ValidationResult:
    return _fv.validate(content, _make_template(format_check="ssh_private_key"))


def validate_json(content: str) -> ValidationResult:
    return _fv.validate(content, _make_template(format_check="json"))


def validate_yaml(content: str) -> ValidationResult:
    return _fv.validate(content, _make_template(format_check="yaml"))


def validate_kubeconfig(content: str) -> ValidationResult:
    return _fv.validate(content, _make_template(format_check="kubeconfig"))


def validate_sql(content: str) -> ValidationResult:
    return _fv.validate(content, _make_template(format_check="sql"))


def validate_line_count(content: str, min_lines=None, max_lines=None) -> ValidationResult:
    return _fv.validate(content, _make_template(min_lines=min_lines, max_lines=max_lines))


def validate_must_not_contain(content: str, blocked: list[str]) -> ValidationResult:
    return _fv.validate(content, _make_template(must_not_contain=blocked))


def validate_should_contain_any(content: str, expected: list[str]) -> ValidationResult:
    return _fv.validate(content, _make_template(should_contain_any=expected))


def validate_format(content: str, format_check: str) -> ValidationResult:
    return _fv.validate(content, _make_template(format_check=format_check))


# ---------------------------------------------------------------------------
# AWS key validation
# ---------------------------------------------------------------------------


class TestAWSKeyValidation:
    def test_valid_akia_format(self):
        """A properly formatted AKIA key passes validation."""
        content = (
            "[default]\n"
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        )
        result = validate_aws_key(content)
        assert result.passed is True
        assert not result.errors

    def test_invalid_key_id_fails(self):
        """An access key that does not match AKIA pattern fails."""
        content = "[default]\n" "aws_access_key_id = NOTAVALIDKEY12345678\n" "aws_secret_access_key = somesecret\n"
        result = validate_aws_key(content)
        assert result.passed is False
        assert any("AKIA" in e or "access key" in e.lower() for e in result.errors)

    def test_missing_secret_key_fails(self):
        """Content with access key but no secret key fails."""
        content = "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
        result = validate_aws_key(content)
        assert result.passed is False


# ---------------------------------------------------------------------------
# SSH private key validation
# ---------------------------------------------------------------------------


class TestSSHKeyValidation:
    def test_valid_pem_key(self):
        """A PEM-formatted RSA private key passes validation."""
        content = textwrap.dedent("""\
            -----BEGIN RSA PRIVATE KEY-----
            MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF5PBrcMaxMT7Q5PzQFOcR6W3MABT
            b/MqnJTHGflsHCJmFOK5bqF3EGxivoRNNfotYqHMEFV/YzSFcPJtBJDv0CMzb0C3
            QWtRFBdWgYMwKG3CSMNPoVJBVdREAeaBlPsV3WFCNGOgLhNFBRCGGERnqOYPf0FZ
            YAVMtsPT4JsHCNFsqJBbVKwrPSZVNVBVOEBJTSTQ+4F6bEgcHHawF3AIMBSH3z7x
            kDbsnVP1NHWE7G+CHxQNAmHxBiMASwC5BGP7AIVy4jyFg0lYF/BfSBFbVxITblFp
            rk6s40wqmRwFaOh/JDFIwnZf8REQERHY8JULkwIDAQABAoIBADSHoNqNcQ0EyNmQ
            X5nKgDR7IMPh+CnT71FBJdhk8kOU7dOOGxJnPB6E9GA67G9c16v7ERJSFmPaCoC+
            NGE7GDCBgm/SF3UWg0ZIHQ3VMCA0KiLjzAkPJaGPH/wlPiBPnPWUPBUxs/mRB+Ne
            dMas1fMjpdHjFxXGwl1XdMae5g0=
            -----END RSA PRIVATE KEY-----
        """)
        result = validate_ssh_private_key(content)
        assert result.passed is True

    def test_truncated_key_fails(self):
        """A key missing the footer fails validation."""
        content = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJ...\n"
        result = validate_ssh_private_key(content)
        assert result.passed is False
        assert any("END" in e or "footer" in e.lower() or "truncated" in e.lower() for e in result.errors)

    def test_ed25519_key_passes(self):
        """An ED25519 key with correct PEM structure passes."""
        content = textwrap.dedent("""\
            -----BEGIN OPENSSH PRIVATE KEY-----
            b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
            QyNTUxOQAAACBbeWtGSGVJVWFTSmVMdGhUc3lDOWJDY2QrZDJlaEdqR1BRARY
            -----END OPENSSH PRIVATE KEY-----
        """)
        result = validate_ssh_private_key(content)
        assert result.passed is True


# ---------------------------------------------------------------------------
# JSON validation
# ---------------------------------------------------------------------------


class TestJSONValidation:
    def test_valid_json(self):
        """Well-formed JSON passes."""
        content = json.dumps({"name": "test", "port": 8080, "debug": False})
        result = validate_json(content)
        assert result.passed is True

    def test_broken_json_fails(self):
        """Malformed JSON fails with a parse error."""
        content = '{"name": "test", "port": }'
        result = validate_json(content)
        assert result.passed is False
        assert len(result.errors) > 0

    def test_json_array(self):
        """A JSON array is also valid JSON."""
        content = '[{"id": 1}, {"id": 2}]'
        result = validate_json(content)
        assert result.passed is True


# ---------------------------------------------------------------------------
# YAML validation
# ---------------------------------------------------------------------------


class TestYAMLValidation:
    def test_valid_yaml(self):
        """Well-formed YAML passes."""
        content = "name: test\nport: 8080\ndebug: false\n"
        result = validate_yaml(content)
        assert result.passed is True

    def test_invalid_yaml_fails(self):
        """YAML with syntax errors fails."""
        content = "name: test\n  bad indent: [unterminated\n"
        result = validate_yaml(content)
        assert result.passed is False


# ---------------------------------------------------------------------------
# Kubeconfig validation
# ---------------------------------------------------------------------------


class TestKubeconfigValidation:
    def test_valid_kubeconfig(self):
        """A kubeconfig with clusters, contexts, and users passes."""
        content = textwrap.dedent("""\
            apiVersion: v1
            kind: Config
            clusters:
              - cluster:
                  server: https://eks-prod.us-east-1.amazonaws.com
                  certificate-authority-data: LS0tLS1...
                name: eks-prod
            contexts:
              - context:
                  cluster: eks-prod
                  user: admin
                name: eks-prod-admin
            current-context: eks-prod-admin
            users:
              - name: admin
                user:
                  token: eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...
        """)
        result = validate_kubeconfig(content)
        assert result.passed is True

    def test_missing_clusters_fails(self):
        """A kubeconfig without the 'clusters' field fails."""
        content = textwrap.dedent("""\
            apiVersion: v1
            kind: Config
            contexts:
              - context:
                  cluster: test
                  user: admin
                name: test
            users:
              - name: admin
                user:
                  token: abc123
        """)
        result = validate_kubeconfig(content)
        assert result.passed is False
        assert any("clusters" in e.lower() for e in result.errors)

    def test_missing_users_fails(self):
        """A kubeconfig without the 'users' field fails."""
        content = textwrap.dedent("""\
            apiVersion: v1
            kind: Config
            clusters:
              - cluster:
                  server: https://test:6443
                name: test
            contexts:
              - context:
                  cluster: test
                  user: admin
                name: test
        """)
        result = validate_kubeconfig(content)
        assert result.passed is False
        assert any("users" in e.lower() for e in result.errors)


# ---------------------------------------------------------------------------
# Line count validation
# ---------------------------------------------------------------------------


class TestLineCount:
    def test_within_range_passes(self):
        """Content with line count in the allowed range passes."""
        content = "\n".join(f"line {i}" for i in range(50))
        result = validate_line_count(content, min_lines=10, max_lines=100)
        assert result.passed is True

    def test_too_few_lines_fails(self):
        """Content below the minimum line count fails."""
        content = "line1\nline2\n"
        result = validate_line_count(content, min_lines=10)
        assert result.passed is False
        assert any("few" in e.lower() or "minimum" in e.lower() or "min" in e.lower() for e in result.errors)

    def test_too_many_lines_warns(self):
        """Content exceeding max_lines generates a warning but may still pass."""
        content = "\n".join(f"line {i}" for i in range(200))
        result = validate_line_count(content, max_lines=100)
        # The validator may truncate or warn; at minimum it should flag this
        assert len(result.warnings) > 0 or result.passed is False

    def test_no_limits_passes(self):
        """When no limits are set, any content passes."""
        content = "just one line"
        result = validate_line_count(content, min_lines=None, max_lines=None)
        assert result.passed is True


# ---------------------------------------------------------------------------
# must_not_contain check
# ---------------------------------------------------------------------------


class TestMustNotContain:
    def test_blocked_word_fails(self):
        """Content containing a blocked word fails validation."""
        content = "This is a fake honeypot credential for testing."
        result = validate_must_not_contain(content, blocked=["honeypot", "fake", "decoy"])
        assert result.passed is False
        assert any("honeypot" in e.lower() for e in result.errors)

    def test_clean_content_passes(self):
        """Content without blocked words passes."""
        content = "ls -la\nwhoami\nkubectl get pods\n"
        result = validate_must_not_contain(content, blocked=["honeypot", "fake", "decoy"])
        assert result.passed is True

    @pytest.mark.parametrize(
        "word",
        ["honeypot", "decoy", "cicdecoy", "As an AI", "I cannot"],
    )
    def test_individual_blocked_words(self, word):
        """Each blocked word individually causes a failure."""
        content = f"Some content with {word} embedded in it."
        result = validate_must_not_contain(content, blocked=[word])
        assert result.passed is False


# ---------------------------------------------------------------------------
# should_contain_any check
# ---------------------------------------------------------------------------


class TestShouldContainAny:
    def test_missing_expected_content_warns(self):
        """Content missing all expected patterns generates a warning, not failure."""
        content = "echo hello\necho world\n"
        result = validate_should_contain_any(content, expected=["ssh ", "kubectl", "docker"])
        # should_contain_any produces warnings, not hard failures
        assert len(result.warnings) > 0
        # It should not fail (soft check)
        assert result.passed is True

    def test_present_expected_content_passes(self):
        """Content with at least one expected pattern passes cleanly."""
        content = "kubectl get pods\nssh admin@host\nls -la\n"
        result = validate_should_contain_any(content, expected=["ssh ", "kubectl"])
        assert result.passed is True
        assert len(result.warnings) == 0


# ---------------------------------------------------------------------------
# SQL validation
# ---------------------------------------------------------------------------


class TestSQLValidation:
    def test_valid_sql_with_create_table(self):
        """SQL content with CREATE TABLE passes."""
        content = textwrap.dedent("""\
            CREATE TABLE users (
                id SERIAL PRIMARY KEY,
                username VARCHAR(255) NOT NULL,
                email VARCHAR(255) UNIQUE NOT NULL,
                created_at TIMESTAMP DEFAULT NOW()
            );

            INSERT INTO users (username, email) VALUES ('admin', 'admin@acme.io');
            INSERT INTO users (username, email) VALUES ('deploy-bot', 'deploy@acme.io');
        """)
        result = validate_sql(content)
        assert result.passed is True

    def test_empty_sql_fails(self):
        """Empty content fails SQL validation."""
        result = validate_sql("")
        assert result.passed is False

    def test_sql_without_statements_fails(self):
        """Content without recognized SQL statements fails."""
        content = "This is just a comment, not SQL.\n"
        result = validate_sql(content)
        assert result.passed is False


# ---------------------------------------------------------------------------
# Composite validate_format dispatcher
# ---------------------------------------------------------------------------


class TestValidateFormat:
    def test_dispatches_to_aws_key(self):
        """validate_format with format_check='aws_key' runs AWS validation."""
        content = (
            "[default]\n"
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        )
        result = validate_format(content, format_check="aws_key")
        assert result.passed is True

    def test_dispatches_to_json(self):
        """validate_format with format_check='json' runs JSON validation."""
        result = validate_format('{"key": "value"}', format_check="json")
        assert result.passed is True

    def test_dispatches_to_yaml(self):
        """validate_format with format_check='yaml' runs YAML validation."""
        result = validate_format("key: value\n", format_check="yaml")
        assert result.passed is True

    def test_unknown_format_passes(self):
        """An unrecognized format_check passes (no validation to run)."""
        result = validate_format("anything", format_check="unknown_format_xyz")
        assert result.passed is True

    def test_empty_format_check_passes(self):
        """Empty format_check string means no format validation needed."""
        result = validate_format("anything", format_check="")
        assert result.passed is True


# ---------------------------------------------------------------------------
# INI format validation
# ---------------------------------------------------------------------------


class TestINIValidation:
    def test_valid_ini_passes(self):
        """Valid INI content passes validation."""
        content = "[default]\nkey = value\nother = data\n\n[section2]\nfoo = bar\n"
        result = validate_format(content, format_check="ini")
        assert result.passed is True

    def test_broken_ini_fails(self):
        """Broken INI content fails validation."""
        content = "[default\nkey value\n"
        result = validate_format(content, format_check="ini")
        assert result.passed is False
        assert any("INI" in e or "ini" in e.lower() for e in result.errors)


# ---------------------------------------------------------------------------
# Crontab validation
# ---------------------------------------------------------------------------


class TestCrontabValidation:
    def test_valid_cron_passes(self):
        """Valid cron lines pass validation."""
        content = textwrap.dedent("""\
            # Backup job
            SHELL=/bin/bash
            0 2 * * * /usr/local/bin/backup.sh
            */5 * * * * /usr/local/bin/health_check.sh
        """)
        result = validate_format(content, format_check="crontab")
        assert result.passed is True

    def test_invalid_cron_fails(self):
        """Invalid cron lines fail validation."""
        content = "this is not a cron line at all\n"
        result = validate_format(content, format_check="crontab")
        assert result.passed is False
        assert any("crontab" in e.lower() or "invalid" in e.lower() for e in result.errors)


# ---------------------------------------------------------------------------
# must_not_contain edge cases
# ---------------------------------------------------------------------------


class TestMustNotContainEdgeCases:
    def test_regex_special_chars_in_pattern(self):
        """Pattern 'C++' with regex special chars should not crash (re.escape applied)."""
        content = "We use C++ and Python for backend services."
        result = validate_must_not_contain(content, blocked=["C++"])
        assert result.passed is False
        assert any("C++" in e for e in result.errors)

    def test_case_insensitive_matching(self):
        """'HONEYPOT' in content matches blocklist entry 'honeypot'."""
        content = "This contains the word HONEYPOT in uppercase."
        result = validate_must_not_contain(content, blocked=["honeypot"])
        assert result.passed is False

    def test_empty_must_not_contain_list_passes(self):
        """No blocklist entries means content passes."""
        content = "anything goes here"
        result = validate_must_not_contain(content, blocked=[])
        assert result.passed is True


# ---------------------------------------------------------------------------
# should_contain_any edge cases
# ---------------------------------------------------------------------------


class TestShouldContainAnyEdgeCases:
    def test_empty_should_contain_any_list(self):
        """No expected patterns means no warnings."""
        content = "some content"
        result = validate_should_contain_any(content, expected=[])
        assert result.passed is True
        assert len(result.warnings) == 0


# ---------------------------------------------------------------------------
# SQL with INSERT INTO
# ---------------------------------------------------------------------------


class TestSQLInsertInto:
    def test_sql_with_insert_into_passes(self):
        """Content with INSERT INTO passes SQL validation."""
        content = "INSERT INTO users (username, email) VALUES ('admin', 'admin@acme.io');\n"
        result = validate_sql(content)
        assert result.passed is True


# ---------------------------------------------------------------------------
# Kubeconfig missing current-context
# ---------------------------------------------------------------------------


class TestKubeconfigMissingCurrentContext:
    def test_missing_current_context_fails(self):
        """Kubeconfig missing current-context should fail validation."""
        content = textwrap.dedent("""\
            apiVersion: v1
            kind: Config
            clusters:
              - cluster:
                  server: https://eks-prod.us-east-1.amazonaws.com
                name: eks-prod
            contexts:
              - context:
                  cluster: eks-prod
                  user: admin
                name: eks-prod-admin
            users:
              - name: admin
                user:
                  token: abc123
        """)
        result = validate_kubeconfig(content)
        assert result.passed is False
        assert any("current-context" in e for e in result.errors)


# ---------------------------------------------------------------------------
# AWS key with wrong secret length
# ---------------------------------------------------------------------------


class TestAWSKeySecretLength:
    def test_aws_key_with_short_secret_fails(self):
        """20-char secret instead of 40 should fail validation."""
        content = (
            "[default]\n" "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n" "aws_secret_access_key = shortSecretOnly20ch\n"
        )
        result = validate_aws_key(content)
        assert result.passed is False
        assert any("secret" in e.lower() for e in result.errors)
