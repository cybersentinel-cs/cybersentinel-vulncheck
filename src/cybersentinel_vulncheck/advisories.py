"""Validation for operator-supplied local advisory databases."""

import json
from pathlib import Path

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from cybersentinel_vulncheck.models import Advisory

MAX_ADVISORY_BYTES = 5 * 1024 * 1024
_ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}


class AdvisoryError(ValueError):
    """Raised when an advisory database is invalid."""


def load_advisories(path_value: str | Path) -> list[Advisory]:
    """Load and validate a bounded JSON advisory database."""
    path = Path(path_value)
    try:
        if path.stat().st_size > MAX_ADVISORY_BYTES:
            raise AdvisoryError("Advisory database exceeds the 5 MiB size limit.")
        payload = json.loads(path.read_text(encoding="utf-8"))
    except AdvisoryError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AdvisoryError(f"Unable to read advisory database: {exc}") from exc

    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise AdvisoryError("Unsupported or invalid advisory database schema.")
    records = payload.get("advisories")
    if not isinstance(records, list):
        raise AdvisoryError("Advisories must be a list.")

    advisories: list[Advisory] = []
    seen: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            raise AdvisoryError("Advisory records must be objects.")
        advisory_id = record.get("id")
        package = record.get("package")
        affected = record.get("affected")
        severity = record.get("severity")
        summary = record.get("summary")
        if not all(isinstance(item, str) and item.strip() for item in (
            advisory_id, package, affected, severity, summary
        )):
            raise AdvisoryError(
                "Advisory id, package, affected, severity, and summary are required."
            )
        if advisory_id in seen:
            raise AdvisoryError(f"Duplicate advisory id: {advisory_id}")
        if severity.lower() not in _ALLOWED_SEVERITIES:
            raise AdvisoryError(f"Invalid severity for {advisory_id}: {severity}")
        try:
            SpecifierSet(affected)
        except InvalidSpecifier as exc:
            raise AdvisoryError(f"Invalid affected-version specifier for {advisory_id}.") from exc
        fixed = record.get("fixed_version")
        if fixed is not None:
            if not isinstance(fixed, str):
                raise AdvisoryError(f"Invalid fixed_version for {advisory_id}.")
            try:
                Version(fixed)
            except InvalidVersion as exc:
                raise AdvisoryError(
                    f"Invalid fixed_version for {advisory_id}."
                ) from exc
        advisories.append(
            Advisory(
                id=advisory_id,
                package=package,
                affected=affected,
                severity=severity.lower(),
                summary=summary,
                fixed_version=fixed,
            )
        )
        seen.add(advisory_id)
    return advisories
