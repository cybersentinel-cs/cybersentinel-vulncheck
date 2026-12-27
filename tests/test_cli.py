import json

import pytest

from cybersentinel_vulncheck.cli import main


def test_cli_audits_requirements_and_writes_report(monkeypatch, tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("demo==1.5.0\n")
    advisories = tmp_path / "advisories.json"
    advisories.write_text(json.dumps({
        "schema_version": 1,
        "advisories": [{
            "id": "CVE-2025-0001",
            "package": "demo",
            "affected": "<2",
            "severity": "high",
            "summary": "Example vulnerability",
            "fixed_version": "2",
        }],
    }))
    output = tmp_path / "audit.json"
    monkeypatch.setattr(
        "sys.argv",
        ["cs-vulncheck", "audit", str(manifest), "--advisories", str(advisories),
         "--output", str(output)],
    )
    assert main() == 1
    report = json.loads(output.read_text())
    assert report["findings"][0]["advisory_id"] == "CVE-2025-0001"


def test_cli_clean_audit_returns_zero(monkeypatch, tmp_path, capsys):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("demo==3.0.0\n")
    advisories = tmp_path / "advisories.json"
    advisories.write_text(json.dumps({"schema_version": 1, "advisories": []}))
    monkeypatch.setattr(
        "sys.argv",
        ["cs-vulncheck", "audit", str(manifest), "--advisories", str(advisories)],
    )
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["summary"]["high"] == 0


def test_cli_rejects_invalid_advisory_file(monkeypatch, tmp_path, capsys):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("demo==1.0\n")
    advisories = tmp_path / "bad.json"
    advisories.write_text("{}")
    monkeypatch.setattr(
        "sys.argv",
        ["cs-vulncheck", "audit", str(manifest), "--advisories", str(advisories)],
    )
    assert main() == 2
    assert "Error:" in capsys.readouterr().err



def test_cli_reports_output_write_error(monkeypatch, tmp_path, capsys):
    from pathlib import Path

    manifest = tmp_path / "requirements.txt"
    manifest.write_text("demo==1.0\n")
    advisories = tmp_path / "advisories.json"
    advisories.write_text(json.dumps({"schema_version": 1, "advisories": []}))

    def fail_write(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(Path, "write_text", fail_write)
    monkeypatch.setattr(
        "sys.argv",
        ["cs-vulncheck", "audit", str(manifest), "--advisories", str(advisories),
         "--output", str(tmp_path / "report.json")],
    )
    assert main() == 2
    assert "disk full" in capsys.readouterr().err


def test_cli_module_entrypoint(monkeypatch):
    import runpy

    monkeypatch.setattr("cybersentinel_vulncheck.cli.main", lambda: 7)
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("cybersentinel_vulncheck.__main__", run_name="__main__")
    assert exc_info.value.code == 7



def test_cli_validates_advisory_database_and_reports_digest(monkeypatch, tmp_path, capsys):
    database = tmp_path / "advisories.json"
    database.write_text(json.dumps({
        "schema_version": 1,
        "metadata": {
            "source": "NVD",
            "retrieved_at": "2026-12-27T12:00:00Z",
        },
        "advisories": [],
    }))
    monkeypatch.setattr(
        "sys.argv", ["cs-vulncheck", "validate-advisories", str(database)]
    )
    assert main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "valid"
    assert result["provenance"]["source"] == "NVD"
    assert len(result["provenance"]["database_sha256"]) == 64


def test_cli_marks_stale_advisory_database(monkeypatch, tmp_path, capsys):
    database = tmp_path / "old.json"
    database.write_text(json.dumps({
        "schema_version": 1,
        "metadata": {"source": "OSV", "retrieved_at": "2020-01-01T00:00:00Z"},
        "advisories": [],
    }))
    monkeypatch.setattr(
        "sys.argv",
        ["cs-vulncheck", "validate-advisories", str(database), "--max-age-days", "30"],
    )
    assert main() == 1
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "stale"
    assert result["provenance"]["freshness"]["status"] == "stale"


def test_cli_refuses_audit_with_stale_advisories(monkeypatch, tmp_path, capsys):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("demo==1.0\n")
    database = tmp_path / "old.json"
    database.write_text(json.dumps({
        "schema_version": 1,
        "metadata": {"source": "OSV", "retrieved_at": "2020-01-01T00:00:00Z"},
        "advisories": [],
    }))
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-vulncheck", "audit", str(manifest), "--advisories", str(database),
            "--max-advisory-age-days", "30",
        ],
    )
    assert main() == 2
    assert "stale" in capsys.readouterr().err
