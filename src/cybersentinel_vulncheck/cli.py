"""Command-line interface for CyberSentinel VulnCheck."""

import argparse
import json
import sys
from pathlib import Path

from cybersentinel_vulncheck import __version__
from cybersentinel_vulncheck.advisories import (
    AdvisoryError,
    evaluate_advisory_freshness,
    load_advisory_database,
)
from cybersentinel_vulncheck.auditor import audit_dependencies
from cybersentinel_vulncheck.cache import cache_advisory_database, verify_cached_advisory
from cybersentinel_vulncheck.manifests import ManifestError, load_dependencies


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cs-vulncheck",
        description="Offline dependency auditing against a local advisory database.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("audit", help="Audit a local Python dependency manifest.")
    audit.add_argument("manifest", type=Path, help="requirements.txt or pyproject.toml.")
    audit.add_argument("--advisories", type=Path, required=True, help="Local advisory JSON file.")
    audit.add_argument("--output", type=Path, help="Write JSON report to this path.")
    audit.add_argument(
        "--max-advisory-age-days",
        type=int,
        help="Refuse the audit if the advisory database is older than this many days.",
    )

    validate = commands.add_parser(
        "validate-advisories", help="Validate a local advisory database and show its provenance."
    )
    validate.add_argument("database", type=Path, help="Local advisory JSON file.")
    validate.add_argument(
        "--max-age-days",
        type=int,
        help="Mark the database stale when its retrieval age exceeds this many days.",
    )

    cache = commands.add_parser(
        "cache-advisories", help="Validate and store an immutable local advisory snapshot."
    )
    cache.add_argument("database", type=Path, help="Local advisory JSON file.")
    cache.add_argument("--cache-dir", type=Path, required=True, help="Local cache directory.")

    verify_cache = commands.add_parser(
        "verify-cache", help="Verify a content-addressed advisory cache entry."
    )
    verify_cache.add_argument("database", type=Path, help="Cached SHA-256-named JSON file.")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.command == "cache-advisories":
            result = cache_advisory_database(args.database, args.cache_dir)
            sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\\n")
            return 0
        if args.command == "verify-cache":
            result = verify_cached_advisory(args.database)
            sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\\n")
            return 0
        if args.command == "validate-advisories":
            _, provenance = load_advisory_database(args.database)
            freshness = evaluate_advisory_freshness(provenance, args.max_age_days)
            provenance["freshness"] = freshness
            status = "stale" if freshness["status"] == "stale" else "valid"
            sys.stdout.write(json.dumps({
                "status": status,
                "provenance": provenance,
            }, indent=2, ensure_ascii=False) + "\n")
            return 1 if status == "stale" else 0

        dependencies = load_dependencies(args.manifest)
        advisories, provenance = load_advisory_database(args.advisories)
        freshness = evaluate_advisory_freshness(
            provenance, args.max_advisory_age_days
        )
        if freshness["status"] == "stale":
            raise AdvisoryError(
                "Advisory database is stale: "
                f"{freshness['age_days']} days old; maximum is "
                f"{freshness['max_age_days']} days."
            )
        provenance["freshness"] = freshness
        report = audit_dependencies(
            dependencies,
            advisories,
            manifest_name=args.manifest.name,
            advisory_source=args.advisories.name,
            advisory_provenance=provenance,
        )
    except (ManifestError, AdvisoryError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"
    if args.output:
        try:
            args.output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Error writing report: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(rendered)
    return 1 if report.findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
