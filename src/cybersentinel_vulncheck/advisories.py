"""Validation and provenance extraction for operator-supplied advisory databases."""

import hashlib
import json
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from cybersentinel_vulncheck.models import Advisory

MAX_ADVISORY_BYTES = 5 * 1024 * 1024
_ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}


class AdvisoryError(ValueError):
    """Raised when an advisory database is invalid."""


def _parse_timestamp(value: object, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise AdvisoryError(f"Advisory metadata {field} must be an ISO-8601 timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AdvisoryError(f"Invalid advisory metadata timestamp: {field}.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise AdvisoryError(f"Advisory metadata {field} must include a timezone.")
    return parsed.isoformat()


def load_advisory_database(
    path_value: str | Path,
) -> tuple[list[Advisory], dict[str, object]]:
    """Load advisory records and return verifiable local-source provenance."""
    path = Path(path_value)
    try:
        if path.stat().st_size > MAX_ADVISORY_BYTES:
            raise AdvisoryError("Advisory database exceeds the 5 MiB size limit.")
        raw = path.read_bytes()
        payload = json.loads(raw.decode("utf-8"))
    except AdvisoryError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AdvisoryError(f"Unable to read advisory database: {exc}") from exc

    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise AdvisoryError("Unsupported or invalid advisory database schema.")
    records = payload.get("advisories")
    if not isinstance(records, list):
        raise AdvisoryError("Advisories must be a list.")

    metadata = payload.get("metadata")
    if metadata is None:
        metadata = {}
    if not isinstance(metadata, dict):
        raise AdvisoryError("Advisory metadata must be an object.")
    source = metadata.get("source", "unspecified")
    if not isinstance(source, str) or not source.strip():
        raise AdvisoryError("Advisory metadata source must be a non-empty string.")
    source_url = metadata.get("source_url")
    if source_url is not None:
        parsed_url = urlsplit(source_url) if isinstance(source_url, str) else None
        if not parsed_url or parsed_url.scheme != "https" or not parsed_url.netloc:
            raise AdvisoryError("Advisory metadata source_url must be an HTTPS URL.")
    retrieved_at = _parse_timestamp(metadata.get("retrieved_at"), "retrieved_at")
    published_at = _parse_timestamp(metadata.get("published_at"), "published_at")
    provenance: dict[str, object] = {
        "source": source,
        "source_url": source_url,
        "retrieved_at": retrieved_at,
        "published_at": published_at,
        "metadata_provided": bool(metadata),
        "database_sha256": hashlib.sha256(raw).hexdigest(),
        "advisory_count": len(records),
        "file_name": path.name,
    }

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
    return advisories, provenance


def load_advisories(path_value: str | Path) -> list[Advisory]:
    """Backward-compatible advisory record loader."""
    advisories, _ = load_advisory_database(path_value)
    return advisories



def evaluate_advisory_freshness(
    provenance: dict[str, object],
    max_age_days: int | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    """Evaluate advisory retrieval age without contacting external services."""
    if max_age_days is not None and (
        not isinstance(max_age_days, int) or isinstance(max_age_days, bool) or max_age_days < 0
    ):
        raise AdvisoryError("Maximum advisory age must be a non-negative number of days.")

    retrieved_at = provenance.get("retrieved_at")
    if not retrieved_at:
        if max_age_days is not None:
            raise AdvisoryError(
                "Cannot enforce advisory freshness: metadata has no retrieved_at timestamp."
            )
        return {"status": "unknown", "age_days": None, "max_age_days": None}

    try:
        retrieved = datetime.fromisoformat(str(retrieved_at))
    except ValueError as exc:
        raise AdvisoryError("Advisory retrieved_at timestamp is invalid.") from exc
    if retrieved.tzinfo is None or retrieved.utcoffset() is None:
        raise AdvisoryError("Advisory retrieved_at timestamp must include a timezone.")

    current = now or datetime.now(retrieved.tzinfo)
    if current.tzinfo is None or current.utcoffset() is None:
        raise AdvisoryError("Freshness comparison time must include a timezone.")
    age_seconds = (current - retrieved).total_seconds()
    if age_seconds < -300:
        raise AdvisoryError("Advisory retrieved_at timestamp is in the future.")
    age_days = round(max(age_seconds, 0) / 86400, 2)

    if max_age_days is None:
        status = "not_evaluated"
    else:
        status = "fresh" if age_days <= max_age_days else "stale"
    return {
        "status": status,
        "age_days": age_days,
        "max_age_days": max_age_days,
    }
