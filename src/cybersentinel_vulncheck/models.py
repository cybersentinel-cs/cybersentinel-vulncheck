"""Structured dependency audit models."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


@dataclass
class Dependency:
    """One dependency declaration from a local project manifest."""

    name: str
    version: str | None
    source: str


@dataclass
class Advisory:
    """One operator-supplied vulnerability advisory."""

    id: str
    package: str
    affected: str
    severity: str
    summary: str
    fixed_version: str | None = None


@dataclass
class AuditFinding:
    """A dependency-to-advisory match or unresolved audit result."""

    package: str
    version: str | None
    advisory_id: str
    severity: str
    status: str
    summary: str
    affected: str
    fixed_version: str | None
    source: str


@dataclass
class AuditReport:
    """Complete local dependency audit report."""

    manifest: str
    advisory_source: str
    dependencies_checked: int
    findings: list[AuditFinding] = field(default_factory=list)
    unresolved: list[dict] = field(default_factory=list)
    advisory_provenance: dict = field(default_factory=dict)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    tool: str = "CyberSentinel VulnCheck"
    version: str = "0.1.0"

    @property
    def summary(self) -> dict[str, int]:
        return {
            "critical": sum(item.severity == "critical" for item in self.findings),
            "high": sum(item.severity == "high" for item in self.findings),
            "medium": sum(item.severity == "medium" for item in self.findings),
            "low": sum(item.severity == "low" for item in self.findings),
            "info": sum(item.severity == "info" for item in self.findings),
            "total_affected": len(self.findings),
            "unresolved": len(self.unresolved),
        }

    def to_dict(self) -> dict:
        payload = asdict(self)
        payload["report_schema_version"] = "1.0"
        payload["report_type"] = "dependency_audit"
        payload["summary"] = self.summary
        return payload
