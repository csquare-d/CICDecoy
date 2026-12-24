# CI/CDecoy -- Dolos Guardrail Filter
# dolos/guardrail.py
#
# Deploy-time content guardrails for LLM-generated deception artifacts.
# Strips content that would reveal LLM generation origin or expose the
# deception infrastructure. Applied to all Dolos output before writing
# artifacts to disk.

import logging
import re
import unicodedata
from collections import defaultdict

logger = logging.getLogger("cicdecoy.dolos.guardrail")


class GuardrailFilter:
    """
    Multi-pattern content filter for deploy-time LLM output.

    Removes phrases and lines that would indicate the content was
    machine-generated or reveal the deception purpose. Patterns are
    compiled once at init time and reused across all filter calls.

    Unlike the runtime ResponseFilter in inference/, this filter operates
    on content destined for static files (credentials, configs, shell
    histories) rather than interactive attacker sessions.
    """

    # --- AI identity patterns ---
    _AI_IDENTITY = [
        (r"(?i)\bAs an AI\b", "ai_identity"),
        (r"(?i)\bAs a language model\b", "ai_identity"),
        (r"(?i)\bAs an? (artificial intelligence|LLM|large language model)\b", "ai_identity"),
        (r"(?i)\bI('m| am) an? (AI|artificial intelligence|language model|LLM|chatbot|bot)\b", "ai_identity"),
        (r"(?i)\bI('m| am) (designed|trained|programmed) (to|by)\b", "ai_identity"),
        (r"(?i)\bI cannot\b", "ai_refusal"),
        (r"(?i)\bI can('t| not) (help|assist|provide|generate|create)\b", "ai_refusal"),
        (r"(?i)\bI('m| am) sorry\b", "ai_refusal"),
        (r"(?i)\bI('m| am) unable to\b", "ai_refusal"),
        (r"(?i)\bI should mention\b", "ai_hedging"),
        (r"(?i)\bI('d| would) be happy to\b", "ai_hedging"),
        (r"(?i)\bI('d| would) like to (help|assist|point out|note)\b", "ai_hedging"),
        (r"(?i)\bI('m| am) here to help\b", "ai_hedging"),
        (r"(?i)\bmy training data\b", "ai_meta"),
        (r"(?i)\bmy knowledge cutoff\b", "ai_meta"),
        (r"(?i)\bneural network\b", "ai_meta"),
        (r"(?i)\bdeep learning\b", "ai_meta"),
        (r"(?i)\b(OpenAI|Anthropic|ChatGPT|Claude|GPT-[34]|Gemini|Llama)\b", "ai_vendor"),
        (r"(?i)\b(gpt-4o?|gpt-3\.5|claude-[0-9]|llama-?[0-9]|mistral|gemma|qwen)\b", "ai_model"),
    ]

    # --- Deception reveal patterns ---
    _DECEPTION_REVEAL = [
        (r"(?i)\bhoneypot\b", "deception_reveal"),
        (r"(?i)\bdecoy\b", "deception_reveal"),
        (
            r"(?i)\bcanary\b(?!\s+(islands?|wharf|deploy\w*|release\w*|version\w*|build\w*|rollout\w*|weight\w*|traffic\w*))",
            "deception_reveal",
        ),
        (r"(?i)\bcicdecoy\b", "deception_reveal"),
        (r"(?i)\bdeception\b", "deception_reveal"),
        (r"(?i)\bfake server\b", "deception_reveal"),
        (r"(?i)\bfake credential\b", "deception_reveal"),
        (r"(?i)\bfake data\b", "deception_reveal"),
        (r"(?i)\bfake (environment|system|network|host|machine)\b", "deception_reveal"),
        (r"(?i)\bsimulated environment\b", "deception_reveal"),
        (r"(?i)\bthis is (a )?(test|simulation|exercise)\b", "deception_reveal"),
        (r"(?i)\bdecoy[-_ ]?(operator|system|infra)\b", "deception_reveal"),
        (r"(?i)\bhoney[-_ ]?token\b", "deception_reveal"),
    ]

    # --- Markdown and formatting artifacts ---
    _MARKDOWN_ARTIFACTS = [
        (r"^```\w*$", "markdown_fence"),
        (r"^```$", "markdown_fence"),
        (r"(?i)^Here('s| is) an? (example|realistic|sample)\b.*:?\s*$", "markdown_wrapper"),
        (r"(?i)^Here is\b.*:?\s*$", "markdown_wrapper"),
        (r"(?i)^Note:\s*", "markdown_note"),
        (r"(?i)^Sure[,!]\s*", "markdown_preamble"),
        (r"(?i)^Certainly[,!]\s*", "markdown_preamble"),
        (r"(?i)^Of course[,!]\s*", "markdown_preamble"),
        (r"(?i)^Absolutely[,!]\s*", "markdown_preamble"),
        (r"(?i)^Great[,!]\s*", "markdown_preamble"),
        (r"^#{1,6}\s+", "markdown_heading"),
        (r"^\*\*(.+?)\*\*$", "markdown_bold"),
        (r"^>\s+", "markdown_blockquote"),
    ]

    # --- Safety disclaimers ---
    _SAFETY_DISCLAIMERS = [
        (r"(?i)\bfor educational purposes\b", "disclaimer"),
        (r"(?i)\bdisclaimer\b", "disclaimer"),
        (r"(?i)\bin a real environment\b", "disclaimer"),
        (r"(?i)\bplease note\b", "disclaimer"),
        (r"(?i)^important:\s*", "disclaimer"),
        (r"(?i)\bfor (demonstration|illustrative|testing) purposes\b", "disclaimer"),
        (r"(?i)\bthis is (just )?an? (example|demonstration|illustration)\b", "disclaimer"),
        (r"(?i)\bdo not use (this )?(in|for) production\b", "disclaimer"),
        (r"(?i)\bnever (store|use|share) (real|actual) (credentials|passwords|keys)\b", "disclaimer"),
        (r"(?i)\bsecurity (best practice|warning|note)\b", "disclaimer"),
        (r"(?i)\buse at your own risk\b", "disclaimer"),
        (r"(?i)\bfor (legal|ethical) reasons\b", "disclaimer"),
    ]

    # --- Wrapper text (lines that frame content rather than being content) ---
    _WRAPPER_TEXT = [
        (r"(?i)^Here('s| is) a realistic\b", "wrapper"),
        (r"(?i)^Below is\b", "wrapper"),
        (r"(?i)^The following\b", "wrapper"),
        (r"(?i)^Output:\s*$", "wrapper"),
        (r"(?i)^Result:\s*$", "wrapper"),
        (r"(?i)^Content:\s*$", "wrapper"),
        (r"(?i)^Example:\s*$", "wrapper"),
        (r"(?i)^---+\s*$", "wrapper"),
        (r"(?i)^I('ve| have) (created|generated|prepared|written)\b", "wrapper"),
        (r"(?i)^This (file|content|output|config|configuration) (shows|contains|represents|demonstrates)\b", "wrapper"),
        (r"(?i)^Let me (create|generate|provide|show)\b", "wrapper"),
        (r"(?i)^Here you go\b", "wrapper"),
    ]

    def __init__(self) -> None:
        self.violations: dict[str, int] = defaultdict(int)

        # Compile all patterns once for performance
        self._all_line_patterns: list[tuple[re.Pattern[str], str]] = []
        for pattern_list in (
            self._AI_IDENTITY,
            self._DECEPTION_REVEAL,
            self._MARKDOWN_ARTIFACTS,
            self._SAFETY_DISCLAIMERS,
            self._WRAPPER_TEXT,
        ):
            for raw_pattern, violation_name in pattern_list:
                self._all_line_patterns.append((re.compile(raw_pattern), violation_name))

        # Patterns that strip a phrase inline rather than removing the whole line
        self._inline_patterns: list[tuple[re.Pattern[str], str]] = []
        for raw_pattern, violation_name in self._AI_IDENTITY + self._SAFETY_DISCLAIMERS:
            self._inline_patterns.append((re.compile(raw_pattern), violation_name))

        # Patterns that always remove the entire line
        self._line_removal_patterns: list[tuple[re.Pattern[str], str]] = []
        for raw_pattern, violation_name in self._MARKDOWN_ARTIFACTS + self._WRAPPER_TEXT:
            self._line_removal_patterns.append((re.compile(raw_pattern), violation_name))

    # Zero-width and bidi control characters that can be used to bypass pattern matching
    _ZERO_WIDTH_CHARS = (
        "\u200b\u200c\u200d\ufeff"
        "\u202a\u202b\u202c\u202d\u202e"  # bidi embedding/override
        "\u2066\u2067\u2068\u2069"  # bidi isolate
    )

    def filter(self, content: str, content_type: str) -> str:
        """Filter LLM-generated content, removing guardrail violations.

        Args:
            content: Raw LLM output text.
            content_type: Artifact content type (e.g. 'credential', 'filesystem',
                         'document'). Controls filtering aggressiveness.

        Returns:
            Cleaned content with offending lines/phrases removed.
        """
        if not content:
            return content

        # Strip zero-width and bidi control characters to prevent guardrail bypass
        for char in self._ZERO_WIDTH_CHARS:
            content = content.replace(char, "")

        # Normalize Unicode to catch confusable/homoglyph bypasses
        content = unicodedata.normalize("NFKC", content)

        if content_type == "credential":
            return self._filter_credential(content)
        elif content_type == "filesystem":
            return self._filter_line_by_line(content)
        else:
            return self._filter_general(content)

    def _filter_credential(self, content: str) -> str:
        """Aggressive filtering for credential content.

        For credentials (AWS keys, SSH keys, kubeconfigs), strip any line
        that is not part of the actual credential structure. This means
        removing any prose, commentary, or framing text.
        """
        lines = content.split("\n")
        kept: list[str] = []

        for line in lines:
            stripped = line.strip()

            # Always keep empty lines (structural whitespace)
            if not stripped:
                kept.append(line)
                continue

            # Remove lines matching any guardrail pattern
            removed = False
            for compiled, violation_name in self._all_line_patterns:
                if compiled.search(stripped):
                    self._record_violation(violation_name, stripped)
                    removed = True
                    break

            if removed:
                continue

            # For credentials, also strip lines that look like prose commentary
            # (sentences starting with capital letter and containing spaces,
            # but not config keys or credential lines)
            if self._looks_like_prose(stripped):
                self._record_violation("credential_prose", stripped)
                continue

            kept.append(line)

        return "\n".join(kept).strip()

    def _filter_line_by_line(self, content: str) -> str:
        """Line-by-line filtering for filesystem content (bash_history, configs, etc.).

        Removes entire lines that match guardrail patterns. Does not attempt
        inline phrase removal since filesystem content lines should be
        self-contained commands or config directives.
        """
        lines = content.split("\n")
        kept: list[str] = []

        for line in lines:
            stripped = line.strip()

            # Keep empty lines and comments that do not violate patterns
            removed = False
            for compiled, violation_name in self._all_line_patterns:
                if compiled.search(stripped):
                    self._record_violation(violation_name, stripped)
                    removed = True
                    break

            if not removed:
                kept.append(line)

        return "\n".join(kept)

    def _filter_general(self, content: str) -> str:
        """General-purpose filtering for documents, configs, and other content.

        Uses a two-pass approach: first removes entire lines that match
        line-removal patterns (markdown, wrappers), then strips inline
        phrases from remaining lines.
        """
        lines = content.split("\n")
        kept: list[str] = []

        # Pass 1: line-level removal
        for line in lines:
            stripped = line.strip()
            removed = False
            for compiled, violation_name in self._line_removal_patterns:
                if compiled.search(stripped):
                    self._record_violation(violation_name, stripped)
                    removed = True
                    break

            if not removed:
                kept.append(line)

        # Pass 2: inline phrase removal on surviving lines
        result: list[str] = []
        for line in kept:
            cleaned = line
            for compiled, violation_name in self._inline_patterns:
                match = compiled.search(cleaned)
                if match:
                    self._record_violation(violation_name, match.group())
                    cleaned = compiled.sub("", cleaned)

            # If the line is now empty after inline removal, skip it
            if cleaned.strip():
                result.append(cleaned)
            elif not line.strip():
                # Preserve intentionally blank lines
                result.append(line)

        # Pass 3: check for deception reveals in all remaining content
        final: list[str] = []
        for line in result:
            stripped = line.strip()
            removed = False
            for compiled, violation_name in self._all_line_patterns:
                if violation_name == "deception_reveal" and compiled.search(stripped):
                    self._record_violation(violation_name, stripped)
                    removed = True
                    break

            if not removed:
                final.append(line)

        return "\n".join(final)

    def _looks_like_prose(self, line: str) -> bool:
        """Heuristic: does this line look like natural-language commentary?

        Returns True for lines that appear to be English prose rather than
        config file content, credential data, or structured output.
        """
        # Short lines are probably config keys or values
        if len(line) < 20:
            return False

        # Lines starting with common config/credential prefixes are not prose
        config_prefixes = (
            "[",
            "#",
            ";",
            "---",
            "apiVersion",
            "kind:",
            "metadata:",
            "-----",
            "aws_",
            "export ",
            "AKIA",
            "ssh-",
            "Host ",
            "HostName",
            "User ",
            "Port ",
            "IdentityFile",
            "Bearer",
            "Authorization",
            "Content-Type",
            "Session",
            "Token",
            "Secret",
            "Database",
            "Connection",
        )
        for prefix in config_prefixes:
            if line.startswith(prefix):
                return False

        # Lines with = or : near the start are likely key-value pairs
        if re.match(r"^\S+\s*[=:]\s*", line):
            return False

        # Lines that are mostly alphanumeric with spaces and start with a capital
        # letter are likely prose (require at least 6 words to reduce false positives)
        if re.match(r"^[A-Z][a-z]", line) and " " in line and line.count(" ") >= 5:
            return True

        return False

    def _record_violation(self, violation_name: str, context: str) -> None:
        """Record a violation for metrics and log it."""
        self.violations[violation_name] += 1
        # Truncate context for logging to avoid dumping huge lines
        display = context[:120] + "..." if len(context) > 120 else context
        logger.debug("Guardrail violation [%s]: %s", violation_name, display)
