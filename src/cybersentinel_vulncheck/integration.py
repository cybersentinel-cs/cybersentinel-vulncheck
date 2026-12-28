"""Normalize VulnCheck audit reports for CyberSentinel suite exchange."""

from pathlib import Path
from typing import Any


def to_integration_report(
    native_report: dict[str, Any], case_id: str | None = None
) -> dict[str, Any]:
    """Convert a native VulnCheck report into Integration Report schema v1.0."""
    findings: list[dict[str, Any]] = []
    observables: list[dict[str, str]] = []
    seen_packages: set[str] = set()

    for item in native_report.get("findings", []):
        package = str(item.get("package", "unknown"))
        version = str(item.get("version") or "unresolved")
        advisory_id = str(item.get("advisory_id", "unknown"))
        description = (
            f"{item.get('summary', 'Affected dependency matched an advisory.')} "
            f"Package: {package}; installed version: {version}; "
            f"affected range: {item.get('affected', 'unspecified')}; "
            f"fixed version: {item.get('fixed_version') or 'not specified'}."
        )
        findings.append(
            {
                "rule_id": "vulncheck.advisory_match",
                "title": f"Vulnerable dependency: {package}",
                "description": description,
                "severity": str(item.get("severity", "unknown")).lower(),
                "observables": [
                    {
                        "type": "other",
                        "value": package,
                        "context": f"Python package version {version}; advisory {advisory_id}",
                    }
                ],
                "advisory_id": advisory_id,
                "package": package,
                "version": item.get("version"),
                "affected": item.get("affected"),
                "fixed_version": item.get("fixed_version"),
                "dependency_source": item.get("source"),
            }
        )
        if package not in seen_packages:
            observables.append(
                {
                    "type": "other",
                    "value": package,
                    "context": "Python dependency identified by the local manifest",
                }
            )
            seen_packages.add(package)

    for item in native_report.get("unresolved", []):
        package = str(item.get("package", "unknown"))
        findings.append(
            {
                "rule_id": "vulncheck.unresolved_dependency",
                "title": f"Dependency audit unresolved: {package}",
                "description": str(item.get("reason", "Dependency could not be evaluated.")),
                "severity": "unknown",
                "package": package,
                "dependency_source": item.get("source"),
                "advisory_id": item.get("advisory_id"),
                "status": "unresolved",
            }
        )

    manifest = str(native_report.get("manifest", "manifest"))
    advisory_source = str(native_report.get("advisory_source", "advisories"))
    artifacts = [
        {"reference": Path(manifest).name, "role": "source"},
        {"reference": Path(advisory_source).name, "role": "source"},
    ]
    digest = native_report.get("advisory_provenance", {}).get("database_sha256")
    if digest:
        artifacts[1]["sha256"] = digest

    summary = native_report.get("summary", {})
    report: dict[str, Any] = {
        "schema_version": "1.0",
        "report_type": "dependency_audit",
        "tool": "CyberSentinel VulnCheck",
        "tool_version": str(native_report.get("version", "0.1.0")),
        "generated_at": native_report["generated_at"],
        "summary": {
            **summary,
            "dependencies_checked": native_report.get("dependencies_checked", 0),
            "finding_count": len(findings),
            "confirmed_advisory_matches": len(native_report.get("findings", [])),
            "unresolved_count": len(native_report.get("unresolved", [])),
        },
        "findings": findings,
        "observables": observables,
        "artifacts": artifacts,
        "provenance": {
            "manifest": Path(manifest).name,
            "advisory_source": Path(advisory_source).name,
            "advisory_database": native_report.get("advisory_provenance", {}),
        },
        "data": native_report,
    }
    if case_id:
        report["case_id"] = case_id
    return report
