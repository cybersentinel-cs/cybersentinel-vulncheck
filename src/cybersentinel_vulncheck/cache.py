"""Content-addressed local cache for validated advisory databases."""

import hashlib
import os
import re
from pathlib import Path

from cybersentinel_vulncheck.advisories import (
    AdvisoryError,
    load_advisory_database,
)

_DIGEST_NAME = re.compile(r"^[0-9a-f]{64}\.json$")


def _write_exclusive(path: Path, content: bytes) -> None:
    descriptor = None
    created = False
    complete = False
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        created = True
        remaining = memoryview(content)
        while remaining:
            written = os.write(descriptor, remaining)
            if written <= 0:
                raise OSError("Incomplete cache write.")
            remaining = remaining[written:]
        os.fsync(descriptor)
        complete = True
    except FileExistsError:
        raise
    except OSError as exc:
        raise AdvisoryError(f"Unable to write advisory cache entry: {exc}") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if created and not complete:
            try:
                path.unlink()
            except OSError:
                pass


def cache_advisory_database(
    source_path: str | Path, cache_dir: str | Path
) -> dict[str, object]:
    """Validate and store exact advisory bytes under their SHA-256 digest."""
    source = Path(source_path)
    if source.is_symlink():
        raise AdvisoryError("Advisory source must not be a symbolic link.")
    advisories, provenance = load_advisory_database(source)
    raw = source.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if provenance["database_sha256"] != digest:
        raise AdvisoryError("Advisory source changed while being cached.")

    directory = Path(cache_dir)
    if directory.is_symlink():
        raise AdvisoryError("Advisory cache directory must not be a symbolic link.")
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise AdvisoryError(f"Unable to create advisory cache directory: {exc}") from exc
    destination = directory / f"{digest}.json"

    try:
        _write_exclusive(destination, raw)
        cache_status = "created"
    except FileExistsError:
        if destination.is_symlink():
            raise AdvisoryError("Existing cache entry must not be a symbolic link.") from None
        try:
            cached = destination.read_bytes()
        except OSError as exc:
            raise AdvisoryError(f"Unable to read existing cache entry: {exc}") from exc
        if hashlib.sha256(cached).hexdigest() != digest or cached != raw:
            raise AdvisoryError(
                "Existing content-addressed cache entry failed integrity check."
            ) from None
        cache_status = "already_present"

    return {
        "status": cache_status,
        "cache_path": str(destination),
        "sha256": digest,
        "advisory_count": len(advisories),
        "source": provenance["source"],
        "retrieved_at": provenance["retrieved_at"],
    }


def verify_cached_advisory(path_value: str | Path) -> dict[str, object]:
    """Verify that a cached database matches its content-addressed filename."""
    path = Path(path_value)
    if path.is_symlink() or not path.is_file():
        raise AdvisoryError("Cached advisory database must be a regular file.")
    if not _DIGEST_NAME.fullmatch(path.name):
        raise AdvisoryError("Cached advisory filename must be a SHA-256 digest with .json suffix.")
    expected = path.stem
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise AdvisoryError(f"Unable to read cached advisory database: {exc}") from exc
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected:
        raise AdvisoryError("Cached advisory database digest does not match its filename.")
    advisories, provenance = load_advisory_database(path)
    if provenance["database_sha256"] != actual:
        raise AdvisoryError("Cached advisory database changed during verification.")
    return {
        "status": "verified",
        "sha256": actual,
        "advisory_count": len(advisories),
        "source": provenance["source"],
        "retrieved_at": provenance["retrieved_at"],
    }
