"""Command-line interface for CyberSentinel VulnCheck."""

import argparse
import json
import sys
from pathlib import Path

from cybersentinel_vulncheck import __version__
from cybersentinel_vulncheck.advisories import AdvisoryError, load_advisories
from cybersentinel_vulncheck.auditor import audit_dependencies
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
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        dependencies = load_dependencies(args.manifest)
        advisories = load_advisories(args.advisories)
        report = audit_dependencies(
            dependencies,
            advisories,
            manifest_name=args.manifest.name,
            advisory_source=args.advisories.name,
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
