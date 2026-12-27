import json

import pytest

from cybersentinel_vulncheck.advisories import AdvisoryError, load_advisories


def test_load_valid_advisory_database(tmp_path):
    path = tmp_path / "advisories.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "advisories": [{
            "id": "CVE-2025-0001",
            "package": "demo",
            "affected": "<2.0",
            "severity": "high",
            "summary": "Example advisory",
            "fixed_version": "2.0",
        }],
    }))
    records = load_advisories(path)
    assert records[0].id == "CVE-2025-0001"
    assert records[0].severity == "high"


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"schema_version": 2, "advisories": []},
        {"schema_version": 1, "advisories": "invalid"},
        {"schema_version": 1, "advisories": [{}]},
        {"schema_version": 1, "advisories": [{
            "id": "X", "package": "demo", "affected": "bad-spec",
            "severity": "high", "summary": "Bad spec",
        }]},
        {"schema_version": 1, "advisories": [{
            "id": "X", "package": "demo", "affected": "<2",
            "severity": "urgent", "summary": "Bad severity",
        }]},
    ],
)
def test_reject_invalid_advisory_database(tmp_path, payload):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(payload))
    with pytest.raises(AdvisoryError):
        load_advisories(path)


def test_reject_duplicate_advisory_ids(tmp_path):
    path = tmp_path / "duplicate.json"
    record = {
        "id": "CVE-2025-0001",
        "package": "demo",
        "affected": "<2",
        "severity": "high",
        "summary": "Example",
    }
    path.write_text(json.dumps({"schema_version": 1, "advisories": [record, record]}))
    with pytest.raises(AdvisoryError, match="Duplicate"):
        load_advisories(path)


def test_missing_advisory_file_is_reported(tmp_path):
    with pytest.raises(AdvisoryError, match="Unable to read"):
        load_advisories(tmp_path / "missing.json")



def test_reject_invalid_fixed_version(tmp_path):
    path = tmp_path / "bad-fixed.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "advisories": [{
            "id": "CVE-2025-0002",
            "package": "demo",
            "affected": "<2",
            "severity": "high",
            "summary": "Bad remediation version",
            "fixed_version": "not-a-version",
        }],
    }))
    with pytest.raises(AdvisoryError, match="fixed_version"):
        load_advisories(path)



def test_reject_non_object_record_and_non_string_fixed_version(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps({"schema_version": 1, "advisories": ["not-an-object"]}))
    with pytest.raises(AdvisoryError, match="objects"):
        load_advisories(path)
    path.write_text(json.dumps({
        "schema_version": 1,
        "advisories": [{
            "id": "CVE-2025-0003",
            "package": "demo",
            "affected": "<2",
            "severity": "high",
            "summary": "Invalid fixed version type",
            "fixed_version": 2,
        }],
    }))
    with pytest.raises(AdvisoryError, match="fixed_version"):
        load_advisories(path)


def test_reject_oversized_advisory_database(tmp_path):
    from cybersentinel_vulncheck.advisories import MAX_ADVISORY_BYTES

    path = tmp_path / "large.json"
    path.write_bytes(b" " * (MAX_ADVISORY_BYTES + 1))
    with pytest.raises(AdvisoryError, match="5 MiB"):
        load_advisories(path)



def test_load_database_records_provenance_and_digest(tmp_path):
    import hashlib

    from cybersentinel_vulncheck.advisories import load_advisory_database

    payload = {
        "schema_version": 1,
        "metadata": {
            "source": "OSV",
            "source_url": "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
            "retrieved_at": "2026-12-27T12:00:00Z",
            "published_at": "2026-12-26T08:00:00+00:00",
        },
        "advisories": [],
    }
    raw = json.dumps(payload).encode()
    path = tmp_path / "osv.json"
    path.write_bytes(raw)
    records, provenance = load_advisory_database(path)
    assert records == []
    assert provenance["source"] == "OSV"
    assert provenance["retrieved_at"] == "2026-12-27T12:00:00+00:00"
    assert provenance["database_sha256"] == hashlib.sha256(raw).hexdigest()
    assert provenance["advisory_count"] == 0
    assert provenance["metadata_provided"] is True


@pytest.mark.parametrize(
    "metadata",
    [
        "not-an-object",
        {"source": ""},
        {"source": "NVD", "retrieved_at": "yesterday"},
        {"source": "NVD", "retrieved_at": "2026-12-27T12:00:00"},
        {"source": "NVD", "source_url": "http://example.com"},
    ],
)
def test_reject_invalid_advisory_provenance(tmp_path, metadata):
    from cybersentinel_vulncheck.advisories import load_advisory_database

    path = tmp_path / "bad-metadata.json"
    path.write_text(json.dumps({"schema_version": 1, "metadata": metadata, "advisories": []}))
    with pytest.raises(AdvisoryError):
        load_advisory_database(path)
