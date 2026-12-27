import hashlib
import json

import pytest

from cybersentinel_vulncheck.advisories import AdvisoryError
from cybersentinel_vulncheck.cache import (
    cache_advisory_database,
    verify_cached_advisory,
)


def _source(tmp_path):
    source = tmp_path / "source.json"
    source.write_text(
        json.dumps({
            "schema_version": 1,
            "metadata": {
                "source": "OSV",
                "retrieved_at": "2026-12-27T12:00:00Z",
            },
            "advisories": [],
        }),
        encoding="utf-8",
    )
    return source


def test_cache_creates_content_addressed_snapshot(tmp_path):
    source = _source(tmp_path)
    result = cache_advisory_database(source, tmp_path / "cache")
    expected = hashlib.sha256(source.read_bytes()).hexdigest()
    assert result["status"] == "created"
    assert result["sha256"] == expected
    assert result["cache_path"].endswith(f"{expected}.json")
    assert verify_cached_advisory(result["cache_path"])["status"] == "verified"


def test_cache_is_idempotent_for_identical_source(tmp_path):
    source = _source(tmp_path)
    cache_dir = tmp_path / "cache"
    first = cache_advisory_database(source, cache_dir)
    second = cache_advisory_database(source, cache_dir)
    assert first["status"] == "created"
    assert second["status"] == "already_present"
    assert first["cache_path"] == second["cache_path"]


def test_cache_preserves_multiple_versions_as_immutable_snapshots(tmp_path):
    source = _source(tmp_path)
    cache_dir = tmp_path / "cache"
    first = cache_advisory_database(source, cache_dir)
    source.write_text(
        json.dumps({"schema_version": 1, "advisories": [{"id": "A"}]}),
        encoding="utf-8",
    )
    with pytest.raises(AdvisoryError):
        cache_advisory_database(source, cache_dir)
    assert verify_cached_advisory(first["cache_path"])["status"] == "verified"


def test_verify_cache_detects_tampering(tmp_path):
    source = _source(tmp_path)
    result = cache_advisory_database(source, tmp_path / "cache")
    path = tmp_path / "cache" / f"{result['sha256']}.json"
    path.write_text('{"schema_version":1,"advisories":[]}', encoding="utf-8")
    with pytest.raises(AdvisoryError, match="digest"):
        verify_cached_advisory(path)


def test_verify_cache_requires_digest_filename(tmp_path):
    path = tmp_path / "advisories.json"
    path.write_text('{"schema_version":1,"advisories":[]}', encoding="utf-8")
    with pytest.raises(AdvisoryError, match="filename"):
        verify_cached_advisory(path)


def test_cache_rejects_symlink_source(tmp_path):
    source = _source(tmp_path)
    link = tmp_path / "source-link.json"
    try:
        link.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are not available.")
    with pytest.raises(AdvisoryError, match="symbolic link"):
        cache_advisory_database(link, tmp_path / "cache")


def test_cache_rejects_symlink_cache_directory(tmp_path):
    source = _source(tmp_path)
    actual = tmp_path / "actual-cache"
    actual.mkdir()
    link = tmp_path / "cache-link"
    try:
        link.symlink_to(actual, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are not available.")
    with pytest.raises(AdvisoryError, match="symbolic link"):
        cache_advisory_database(source, link)


def test_cache_rejects_invalid_database_without_creating_entry(tmp_path):
    source = tmp_path / "invalid.json"
    source.write_text("{}", encoding="utf-8")
    cache_dir = tmp_path / "cache"
    with pytest.raises(AdvisoryError):
        cache_advisory_database(source, cache_dir)
    assert not cache_dir.exists()
