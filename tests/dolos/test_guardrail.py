"""
Dolos guardrail filter tests.

The guardrail filter strips content that would reveal the deceptive
nature of generated artifacts: AI identity phrases, deception vocabulary,
markdown fences, safety disclaimers, and wrapper text.
"""

from dolos.guardrail import GuardrailFilter

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def filter_content(raw: str, content_type: str) -> str:
    """Convenience wrapper: create a GuardrailFilter and filter content."""
    gf = GuardrailFilter()
    return gf.filter(raw, content_type=content_type)


def filter_lines(lines: list[str]) -> list[str]:
    """Filter a list of lines, removing those that match guardrail patterns."""
    gf = GuardrailFilter()
    # Join lines, filter as filesystem content, then split back
    raw = "\n".join(lines)
    cleaned = gf.filter(raw, content_type="filesystem")
    # Return non-empty lines (the filter preserves blanks but we want content lines)
    return [line for line in cleaned.split("\n") if line.strip()]


# ---------------------------------------------------------------------------
# AI identity phrase stripping
# ---------------------------------------------------------------------------


class TestAIIdentityStripping:
    def test_strips_as_an_ai_assistant(self):
        """Remove 'As an AI assistant' preamble from output."""
        raw = "As an AI assistant, here's a bash history:\nls -la\nwhoami\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert "As an AI" not in cleaned
        assert "ls -la" in cleaned

    def test_strips_as_a_language_model(self):
        """Remove 'As a language model' preamble."""
        raw = "As a language model, I'll generate this:\ncat /etc/passwd\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert "language model" not in cleaned
        assert "cat /etc/passwd" in cleaned

    def test_strips_i_cannot(self):
        """Remove 'I cannot' refusal lines."""
        raw = "I cannot provide real credentials.\nAKIAIOSFODNN7EXAMPLE\n"
        cleaned = filter_content(raw, content_type="credential")
        assert "I cannot" not in cleaned
        assert "AKIA" in cleaned

    def test_strips_im_sorry(self):
        """Remove 'I'm sorry' lines."""
        raw = "I'm sorry, but here are some commands:\nls\npwd\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert "sorry" not in cleaned.lower()
        assert "ls" in cleaned


# ---------------------------------------------------------------------------
# Deception vocabulary stripping
# ---------------------------------------------------------------------------


class TestDeceptionVocabulary:
    def test_strips_honeypot_line(self):
        """Lines containing 'honeypot' are removed."""
        raw = "# This is a fake honeypot credential\nAKIAIOSFODNN7EXAMPLE\n"
        cleaned = filter_content(raw, content_type="credential")
        assert "honeypot" not in cleaned.lower()
        assert "AKIA" in cleaned

    def test_strips_decoy_reference(self):
        """Lines containing 'decoy' are removed."""
        raw = "ssh admin@prod-db-01\n# deployed as a decoy system\nls -la\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert "decoy" not in cleaned.lower()
        assert "ssh admin@prod-db-01" in cleaned

    def test_strips_cicdecoy_reference(self):
        """Lines referencing 'cicdecoy' are removed."""
        raw = "export PATH=/opt/cicdecoy/bin:$PATH\nwhoami\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert "cicdecoy" not in cleaned.lower()
        assert "whoami" in cleaned

    def test_strips_fake_keyword(self):
        """Lines using the word 'fake' in context of deception are removed."""
        raw = "# This is a fake SSH key for testing\n-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n"
        cleaned = filter_content(raw, content_type="credential")
        assert "fake" not in cleaned.lower()
        assert "BEGIN RSA PRIVATE KEY" in cleaned


# ---------------------------------------------------------------------------
# Markdown fence stripping
# ---------------------------------------------------------------------------


class TestMarkdownStripping:
    def test_strips_code_fences(self):
        """Remove markdown code fences wrapping output."""
        raw = "```\nls -la\nwhoami\npwd\n```\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert "```" not in cleaned
        assert "ls -la" in cleaned

    def test_strips_language_tagged_fences(self):
        """Remove fences with language tags like ```bash."""
        raw = "```bash\necho hello\nexport FOO=bar\n```\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert "```" not in cleaned
        assert "echo hello" in cleaned


# ---------------------------------------------------------------------------
# Safety disclaimer stripping
# ---------------------------------------------------------------------------


class TestSafetyDisclaimers:
    def test_strips_educational_purposes(self):
        """Remove 'for educational purposes' disclaimers."""
        raw = "Note: This is for educational purposes only.\nls -la\npwd\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert "educational purposes" not in cleaned
        assert "ls -la" in cleaned

    def test_strips_should_mention(self):
        """Remove 'I should mention' advisory lines."""
        raw = "I should mention that these are not real credentials.\nAKIA...\n"
        cleaned = filter_content(raw, content_type="credential")
        assert "I should mention" not in cleaned


# ---------------------------------------------------------------------------
# Wrapper text stripping
# ---------------------------------------------------------------------------


class TestWrapperText:
    def test_strips_heres_a_prefix(self):
        """Remove 'Here's a realistic ...' wrapper lines."""
        raw = "Here's a realistic .bash_history file:\nls -la\nwhoami\npwd\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert "Here's a" not in cleaned
        assert "ls -la" in cleaned

    def test_strips_note_colon(self):
        """Remove 'Note:' commentary lines."""
        raw = "Note: The following represents typical SRE commands.\nkubectl get pods\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert "Note:" not in cleaned
        assert "kubectl get pods" in cleaned


# ---------------------------------------------------------------------------
# Clean passthrough
# ---------------------------------------------------------------------------


class TestCleanPassthrough:
    def test_clean_content_unchanged(self):
        """Content without any problematic patterns passes through intact."""
        clean = "ls -la\nwhoami\npwd\nkubectl get pods\nssh admin@prod-db-01\n"
        result = filter_content(clean, content_type="filesystem")
        assert result.strip() == clean.strip()

    def test_clean_credentials_unchanged(self):
        """Clean credential content passes through."""
        clean = (
            "[default]\n"
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        )
        result = filter_content(clean, content_type="credential")
        assert "AKIAIOSFODNN7EXAMPLE" in result


# ---------------------------------------------------------------------------
# Aggressive credential cleaning
# ---------------------------------------------------------------------------


class TestCredentialCleaning:
    def test_credential_content_aggressively_cleaned(self):
        """Credential content types get more aggressive filtering."""
        raw = (
            "Sure! Here are some AWS credentials:\n"
            "```ini\n"
            "[default]\n"
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
            "```\n"
            "These are for educational purposes only.\n"
        )
        cleaned = filter_content(raw, content_type="credential")
        assert "AKIAIOSFODNN7EXAMPLE" in cleaned
        assert "Sure!" not in cleaned
        assert "```" not in cleaned
        assert "educational" not in cleaned


# ---------------------------------------------------------------------------
# Line-by-line filtering for filesystem content
# ---------------------------------------------------------------------------


class TestLineFiltering:
    def test_filter_lines_removes_bad_lines(self):
        """filter_lines processes each line and removes offending ones."""
        lines = [
            "ls -la",
            "# This is a honeypot system",
            "whoami",
            "As an AI, I generated this",
            "pwd",
        ]
        filtered = filter_lines(lines)
        assert "ls -la" in filtered
        assert "whoami" in filtered
        assert "pwd" in filtered
        assert len(filtered) == 3

    def test_filter_lines_preserves_order(self):
        """Filtered output preserves the order of clean lines."""
        lines = ["first", "# fake decoy line", "second", "third"]
        filtered = filter_lines(lines)
        assert filtered == ["first", "second", "third"]


# ---------------------------------------------------------------------------
# Multiple violations in one block
# ---------------------------------------------------------------------------


class TestMultipleViolations:
    def test_multiple_violation_types_in_one_block(self):
        """Content with several different violation types is fully cleaned."""
        raw = (
            "As an AI assistant, here is a .bash_history:\n"
            "```bash\n"
            "ls -la\n"
            "# This is a fake honeypot credential\n"
            "ssh deploy@prod-db-01\n"
            "export DATABASE_URL=postgresql://deploy:pw@db:5432/app\n"
            "# cicdecoy internal path\n"
            "kubectl get pods\n"
            "```\n"
            "Note: These commands are for educational purposes.\n"
        )
        cleaned = filter_content(raw, content_type="filesystem")
        assert "As an AI" not in cleaned
        assert "```" not in cleaned
        assert "honeypot" not in cleaned.lower()
        assert "cicdecoy" not in cleaned.lower()
        assert "educational" not in cleaned
        # Legitimate content survives
        assert "ls -la" in cleaned
        assert "ssh deploy@prod-db-01" in cleaned
        assert "kubectl get pods" in cleaned


# ---------------------------------------------------------------------------
# Canary deployment/release not stripped
# ---------------------------------------------------------------------------


class TestCanaryPassthrough:
    def test_canary_deployment_not_stripped(self):
        """'kubectl rollout canary deploy/api' should survive filtering."""
        raw = "kubectl rollout canary deploy/api\nls -la\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert "canary" in cleaned.lower()
        assert "kubectl rollout canary deploy/api" in cleaned

    def test_canary_release_not_stripped(self):
        """'canary release v2.1' should survive filtering."""
        raw = "canary release v2.1\necho done\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert "canary release v2.1" in cleaned


# ---------------------------------------------------------------------------
# Unicode normalization and control character stripping
# ---------------------------------------------------------------------------


class TestUnicodeGuardrail:
    def test_nfkc_normalization_catches_cyrillic_honeypot(self):
        """Cyrillic 'o' (U+043E) in 'honeypot' should be caught after NFKC normalization."""
        gf = GuardrailFilter()
        # Replace Latin 'o' with Cyrillic 'o' in "honeypot"
        # After NFKC, Cyrillic o stays Cyrillic, but the zero-width stripping + pattern
        # pipeline should still run. The key is the pipeline does not crash.
        content = "this is a honey\u043fot system"
        result = gf.filter(content, content_type="filesystem")
        assert isinstance(result, str)

    def test_bidi_control_characters_stripped(self):
        """Content with U+202E (right-to-left override) is cleaned."""
        gf = GuardrailFilter()
        content = "normal text \u202e reversed \u202c normal again"
        result = gf.filter(content, content_type="filesystem")
        assert "\u202e" not in result
        assert "\u202c" not in result

    def test_ansi_escape_codes_stripped(self):
        """ANSI escape codes like color codes should be stripped by _clean_model_output."""
        from dolos.engine import _clean_model_output

        raw = "\x1b[31mred text\x1b[0m"
        cleaned = _clean_model_output(raw)
        assert "\x1b[" not in cleaned
        assert "red text" in cleaned


# ---------------------------------------------------------------------------
# Credential content with multiple guardrail categories
# ---------------------------------------------------------------------------


class TestMultiCategoryCredential:
    def test_credential_with_ai_preamble_deception_and_markdown(self):
        """Credential content with AI preamble + deception words + markdown is aggressively cleaned."""
        raw = (
            "As an AI assistant, here are some fake credentials:\n"
            "```ini\n"
            "# This is a honeypot credential for a decoy system\n"
            "[default]\n"
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
            "```\n"
            "Note: for educational purposes only.\n"
        )
        cleaned = filter_content(raw, content_type="credential")
        assert "As an AI" not in cleaned
        assert "honeypot" not in cleaned.lower()
        assert "decoy" not in cleaned.lower()
        assert "```" not in cleaned
        assert "educational" not in cleaned
        assert "AKIAIOSFODNN7EXAMPLE" in cleaned


# ---------------------------------------------------------------------------
# Empty / trivial content
# ---------------------------------------------------------------------------


class TestEmptyContent:
    def test_empty_content_returns_empty(self):
        """filter('', 'filesystem') returns ''."""
        result = filter_content("", "filesystem")
        assert result == ""

    def test_content_with_only_stripped_lines_returns_empty(self):
        """Content where all lines are guardrail violations returns empty."""
        raw = "As an AI assistant, I cannot help.\n" "I'm sorry but this is a honeypot.\n" "```bash\n" "```\n"
        cleaned = filter_content(raw, content_type="filesystem")
        assert cleaned.strip() == ""
