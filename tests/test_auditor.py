from cybersentinel_vulncheck.auditor import audit_dependencies
from cybersentinel_vulncheck.models import Advisory, Dependency


def test_match_affected_pinned_dependency():
    dependencies = [Dependency("demo", "1.5.0", "requirements.txt:1")]
    advisories = [
        Advisory("CVE-2025-0001", "demo", ">=1.0,<2.0", "high", "Affected demo", "2.0")
    ]
    report = audit_dependencies(dependencies, advisories, "requirements.txt", "local.json")
    assert len(report.findings) == 1
    assert report.findings[0].advisory_id == "CVE-2025-0001"
    assert report.summary["high"] == 1


def test_non_affected_pinned_version_is_clean():
    dependencies = [Dependency("demo", "2.1.0", "requirements.txt:1")]
    advisories = [
        Advisory("CVE-2025-0001", "demo", "<2.0", "high", "Affected demo", "2.0")
    ]
    report = audit_dependencies(dependencies, advisories, "requirements.txt", "local.json")
    assert report.findings == []
    assert report.unresolved == []


def test_unpinned_dependency_is_reported_as_unresolved():
    dependencies = [Dependency("demo", None, "requirements.txt:1")]
    advisories = [
        Advisory("CVE-2025-0001", "demo", "<2.0", "high", "Affected demo", "2.0")
    ]
    report = audit_dependencies(dependencies, advisories, "requirements.txt", "local.json")
    assert report.unresolved[0]["advisory_id"] == "CVE-2025-0001"


def test_package_name_normalization_and_severity_sorting():
    dependencies = [
        Dependency("Demo.Pkg", "1.0", "requirements.txt:1"),
        Dependency("demo-pkg", "1.0", "requirements.txt:2"),
    ]
    advisories = [
        Advisory("LOW-1", "demo-pkg", "<2", "low", "Low issue"),
        Advisory("HIGH-1", "demo-pkg", "<2", "high", "High issue"),
    ]
    report = audit_dependencies(dependencies, advisories, "requirements.txt", "local.json")
    assert report.findings[0].severity == "high"
    assert len(report.findings) == 4



def test_unparseable_pinned_version_is_unresolved():
    dependency = Dependency("demo", "not-a-version", "requirements.txt:1")
    advisory = Advisory("CVE-2025-0002", "demo", "<2", "medium", "Example")
    report = audit_dependencies(
        [dependency], [advisory], "requirements.txt", "local.json"
    )
    assert report.findings == []
    assert report.unresolved[0]["reason"] == "Pinned version could not be normalized."


def test_invalid_advisory_specifier_is_ignored_for_direct_api_call():
    dependency = Dependency("demo", "1.0", "requirements.txt:1")
    advisory = Advisory("BAD-1", "demo", "not-a-specifier", "low", "Bad spec")
    report = audit_dependencies(
        [dependency], [advisory], "requirements.txt", "local.json"
    )
    assert report.findings == []



def test_audit_report_includes_advisory_provenance():
    report = audit_dependencies(
        [Dependency(name="demo", version="1.0", source="requirements.txt:1")],
        [],
        manifest_name="requirements.txt",
        advisory_source="advisories.json",
        advisory_provenance={
            "source": "OSV",
            "database_sha256": "a" * 64,
            "metadata_provided": True,
        },
    )
    assert report.to_dict()["advisory_provenance"]["source"] == "OSV"
    assert report.to_dict()["advisory_provenance"]["database_sha256"] == "a" * 64


def test_audit_report_uses_common_cybersentinel_envelope():
    from cybersentinel_vulncheck.models import AuditReport

    payload = AuditReport(
        manifest="requirements.txt", advisory_source="local.json", dependencies_checked=0
    ).to_dict()
    assert payload["report_schema_version"] == "1.0"
    assert payload["report_type"] == "dependency_audit"
    assert payload["tool"] == "CyberSentinel VulnCheck"
    assert payload["generated_at"]
