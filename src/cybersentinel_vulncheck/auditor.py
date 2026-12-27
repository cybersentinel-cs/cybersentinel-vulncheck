"""Offline dependency-to-advisory matching."""

from collections import defaultdict

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from cybersentinel_vulncheck.models import Advisory, AuditFinding, AuditReport, Dependency


def audit_dependencies(
    dependencies: list[Dependency],
    advisories: list[Advisory],
    manifest_name: str,
    advisory_source: str,
    advisory_provenance: dict | None = None,
) -> AuditReport:
    """Match exact pinned dependency versions against local advisory ranges."""
    by_package: dict[str, list[Advisory]] = defaultdict(list)
    for advisory in advisories:
        by_package[canonicalize_name(advisory.package)].append(advisory)

    report = AuditReport(
        manifest=manifest_name,
        advisory_source=advisory_source,
        dependencies_checked=len(dependencies),
        advisory_provenance=advisory_provenance or {
            "file_name": advisory_source,
            "metadata_provided": False,
        },
    )
    for dependency in dependencies:
        package_key = canonicalize_name(dependency.name)
        matches = by_package.get(package_key, [])
        if not matches:
            continue
        if dependency.version is None:
            for advisory in matches:
                report.unresolved.append({
                    "package": dependency.name,
                    "source": dependency.source,
                    "advisory_id": advisory.id,
                    "reason": "Dependency version is not exactly pinned.",
                })
            continue
        try:
            version = Version(dependency.version)
        except InvalidVersion:
            report.unresolved.append({
                "package": dependency.name,
                "source": dependency.source,
                "reason": "Pinned version could not be normalized.",
            })
            continue
        for advisory in matches:
            try:
                affected = version in SpecifierSet(advisory.affected)
            except InvalidSpecifier:
                affected = False
            if affected:
                report.findings.append(
                    AuditFinding(
                        package=dependency.name,
                        version=dependency.version,
                        advisory_id=advisory.id,
                        severity=advisory.severity,
                        status="affected",
                        summary=advisory.summary,
                        affected=advisory.affected,
                        fixed_version=advisory.fixed_version,
                        source=dependency.source,
                    )
                )
    report.findings.sort(
        key=lambda item: (
            {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[item.severity],
            item.package.casefold(),
            item.advisory_id,
        )
    )
    report.unresolved.sort(
        key=lambda item: (item["package"].casefold(), item.get("advisory_id", ""))
    )
    return report
