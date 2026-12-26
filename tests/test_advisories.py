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
