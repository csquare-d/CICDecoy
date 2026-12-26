# CI/CDecoy -- Dolos CLI Entry Point
# dolos/__main__.py
#
# Command-line interface for the Dolos content generation engine.
# Provides subcommands for generating deception content, validating
# output, testing model compatibility, and planning generation runs.
#
# Usage: python -m dolos <subcommand> [options]

import argparse
import asyncio
import json
import logging
import re
import sys
from pathlib import Path

from dolos import __version__
from dolos.client import MultiBackendClient
from dolos.engine import DolosEngine
from dolos.models import BackendConfig, DolosConfig
from dolos.profile import load_profile

logger = logging.getLogger("cicdecoy.dolos")


def _setup_logging(verbose: bool = False) -> None:
    """Configure logging for CLI usage."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def _build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser with subcommands."""
    parser = argparse.ArgumentParser(
        prog="dolos",
        description="Dolos -- deploy-time deception content generation for CI/CDecoy honeypots",
    )
    parser.add_argument("--version", action="version", version=f"dolos {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # ── generate ──────────────────────────────────────────────
    gen_parser = subparsers.add_parser("generate", help="Generate deception content from a profile")
    gen_parser.add_argument(
        "--profile",
        required=True,
        help="Profile name (built-in) or path to a YAML file",
    )
    gen_parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Output directory for generated artifacts",
    )
    gen_parser.add_argument(
        "--endpoint",
        default="http://localhost:11434",
        help="OpenAI-compatible API endpoint (default: http://localhost:11434)",
    )
    gen_parser.add_argument(
        "--model",
        default="llama3.1:8b",
        help="Model name (default: llama3.1:8b)",
    )
    gen_parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Random seed for reproducible generation",
    )
    gen_parser.add_argument(
        "--max-retries",
        type=int,
        default=3,
        help="Max retries per artifact on validation failure (default: 3)",
    )
    gen_parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="HTTP request timeout in seconds (default: 120)",
    )
    gen_parser.add_argument(
        "--backend-type",
        default="ollama",
        choices=["ollama", "abliterated", "openai", "anthropic", "custom"],
        help="Primary backend type (default: ollama)",
    )
    gen_parser.add_argument(
        "--api-key",
        default="",
        help="API key for the primary backend",
    )
    gen_parser.add_argument(
        "--fallback-endpoint",
        default="",
        help="Fallback backend endpoint URL",
    )
    gen_parser.add_argument(
        "--fallback-model",
        default="",
        help="Fallback backend model name",
    )
    gen_parser.add_argument(
        "--fallback-api-key",
        default="",
        help="API key for the fallback backend",
    )

    # ── validate ──────────────────────────────────────────────
    val_parser = subparsers.add_parser("validate", help="Validate generated content for consistency")
    val_parser.add_argument(
        "directory",
        type=Path,
        help="Directory containing generated artifacts to validate",
    )

    # ── test-model ────────────────────────────────────────────
    test_parser = subparsers.add_parser("test-model", help="Test model endpoint compatibility")
    test_parser.add_argument(
        "--endpoint",
        default="http://localhost:11434",
        help="OpenAI-compatible API endpoint (default: http://localhost:11434)",
    )
    test_parser.add_argument(
        "--model",
        default="llama3.1:8b",
        help="Model name (default: llama3.1:8b)",
    )
    test_parser.add_argument(
        "--backend-type",
        default="ollama",
        choices=["ollama", "abliterated", "openai", "anthropic", "custom"],
        help="Primary backend type (default: ollama)",
    )
    test_parser.add_argument(
        "--api-key",
        default="",
        help="API key for the primary backend",
    )
    test_parser.add_argument(
        "--fallback-endpoint",
        default="",
        help="Fallback backend endpoint URL",
    )
    test_parser.add_argument(
        "--fallback-model",
        default="",
        help="Fallback backend model name",
    )
    test_parser.add_argument(
        "--fallback-api-key",
        default="",
        help="API key for the fallback backend",
    )

    # ── plan ──────────────────────────────────────────────────
    plan_parser = subparsers.add_parser("plan", help="Show what would be generated without calling the LLM")
    plan_parser.add_argument(
        "--profile",
        required=True,
        help="Profile name (built-in) or path to a YAML file",
    )

    return parser


def _build_backends_from_args(args: argparse.Namespace) -> list[BackendConfig]:
    backends = [
        BackendConfig(
            type=getattr(args, "backend_type", "ollama"),
            endpoint=args.endpoint,
            model=args.model,
            api_key=getattr(args, "api_key", ""),
        )
    ]
    fallback_endpoint = getattr(args, "fallback_endpoint", "")
    if fallback_endpoint:
        backends.append(
            BackendConfig(
                type="abliterated",
                endpoint=fallback_endpoint,
                model=getattr(args, "fallback_model", "") or "abliterated-llama3-70b",
                api_key=getattr(args, "fallback_api_key", ""),
            )
        )
    return backends


async def _cmd_generate(args: argparse.Namespace) -> int:
    profile = load_profile(args.profile)
    backends = _build_backends_from_args(args)

    config = DolosConfig(
        endpoint=args.endpoint,
        model=args.model,
        seed=args.seed,
        output_dir=args.output,
        max_retries=args.max_retries,
        timeout=args.timeout,
        backends=backends,
    )

    engine = DolosEngine(config, profile)
    try:
        engine.load_templates()
        artifacts = await engine.generate()

        if not artifacts:
            logger.error("No artifacts were generated")
            return 1

        await engine.write_artifacts(artifacts)

        # Print summary
        print(f"\nGeneration complete: {len(artifacts)} artifacts")
        print(f"Output directory: {config.output_dir}")
        print()

        for artifact in artifacts:
            status = "PASS" if artifact.validation_passed else "WARN"
            honey = " [honeytoken]" if artifact.is_honeytoken else ""
            print(f"  [{status}] {artifact.path}{honey}")

        failed = sum(1 for a in artifacts if not a.validation_passed)
        if failed:
            print(f"\nWarning: {failed} artifact(s) did not pass validation")

        return 0
    finally:
        await engine.close()


async def _cmd_validate(args: argparse.Namespace) -> int:
    """Execute the validate subcommand."""
    directory = args.directory

    if not directory.is_dir():
        logger.error("Directory not found: %s", directory)
        return 1

    # Scan for generated artifacts and check basic consistency
    files = sorted(directory.rglob("*"))
    files = [f for f in files if f.is_file()]

    if not files:
        logger.error("No files found in %s", directory)
        return 1

    print(f"Validating {len(files)} files in {directory}\n")

    # Collect all content for cross-reference checking
    all_content = ""
    file_contents: dict[str, str] = {}
    for f in files:
        try:
            content = f.read_text(encoding="utf-8")
            file_contents[str(f)] = content
            all_content += content + "\n"
        except UnicodeDecodeError:
            logger.warning("Skipping binary file: %s", f)
            continue

    # Check for common problems
    issues: list[str] = []

    # Check for AI artifacts that should have been cleaned
    ai_markers = ["As an AI", "I'm an AI", "language model", "I cannot", "I apologize"]
    for marker in ai_markers:
        for filepath, content in file_contents.items():
            if marker.lower() in content.lower():
                issues.append(f"AI artifact found in {filepath}: contains '{marker}'")

    # Check for placeholder content
    placeholder_markers = ["YOUR_", "CHANGE_ME", "TODO", "FIXME", "placeholder"]
    for marker in placeholder_markers:
        for filepath, content in file_contents.items():
            if marker in content:
                issues.append(f"Placeholder found in {filepath}: contains '{marker}'")

    # Word-boundary check for "xxx" to avoid matching hex strings or similar
    _xxx_re = re.compile(r"\bxxx\b", re.IGNORECASE)
    for filepath, content in file_contents.items():
        if _xxx_re.search(content):
            issues.append(f"Placeholder found in {filepath}: contains 'xxx'")

    # Report results
    if issues:
        print("Issues found:")
        for issue in issues:
            print(f"  - {issue}")
        print(f"\nTotal: {len(issues)} issue(s)")
        return 1
    else:
        print("All checks passed")
        for filepath in sorted(file_contents.keys()):
            line_count = file_contents[filepath].count("\n") + 1
            print(f"  {filepath} ({line_count} lines)")
        return 0


async def _cmd_test_model(args: argparse.Namespace) -> int:
    backends = _build_backends_from_args(args)
    config = DolosConfig(
        endpoint=args.endpoint,
        model=args.model,
        backends=backends,
    )
    client = MultiBackendClient(config)

    print(f"Testing model compatibility across {len(backends)} backend(s)\n")

    try:
        all_results = await client.test_compatibility()
    finally:
        await client.close()

    any_fully_passed = False

    for backend_name, results in all_results.items():
        print(f"  Backend: {backend_name}")
        for key, value in results.items():
            if key == "notes":
                continue
            status = "PASS" if value else "FAIL"
            print(f"    [{status}] {key}: {value}")

        notes = results.get("notes", "")
        if notes:
            print(f"    Notes: {notes}")

        backend_passed = all(v for k, v in results.items() if k != "notes" and isinstance(v, bool))
        if backend_passed:
            any_fully_passed = True
        print()

    if any_fully_passed:
        print("At least one backend is fully compatible with Dolos content generation")
        return 0
    else:
        print("No backend passed all compatibility checks")
        print("Consider using an uncensored model variant (e.g. dolphin-mistral, openhermes)")
        return 1


async def _cmd_plan(args: argparse.Namespace) -> int:
    """Execute the plan subcommand."""
    profile = load_profile(args.profile)

    # Use a dummy config since we won't call the LLM
    config = DolosConfig()
    engine = DolosEngine(config, profile)
    engine.load_templates()

    plan = engine.plan()

    print(f"Profile: {profile.organization.name}")
    print(f"Templates: {len(plan)}")
    print()

    for item in plan:
        print(f"  {item['name']}")
        print(f"    Type: {item['content_type']}")
        print(f"    Path: {item['output_path']}")
        print(f"    Description: {item['description']}")
        rules = item.get("validation_rules", {})
        if rules:
            print(f"    Validation: {json.dumps(rules)}")
        print()

    return 0


def main() -> int:
    """CLI entry point."""
    parser = _build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 1

    _setup_logging(verbose=args.verbose)

    command_map = {
        "generate": _cmd_generate,
        "validate": _cmd_validate,
        "test-model": _cmd_test_model,
        "plan": _cmd_plan,
    }

    handler = command_map.get(args.command)
    if handler is None:
        parser.print_help()
        return 1

    return asyncio.run(handler(args))


if __name__ == "__main__":
    sys.exit(main())
