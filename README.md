# CyberSentinel VulnCheck

**CyberSentinel VulnCheck** is a local dependency vulnerability auditing toolkit. It compares dependency manifests with an advisory database supplied by the operator.

## Initial capabilities

- Parse pinned Python dependencies from `requirements.txt` and `pyproject.toml`.
- Load a local JSON advisory database.
- Match exact dependency versions against affected-version specifiers.
- Report affected and unresolved dependencies with severity and remediation metadata.
- Export structured JSON results.
- Operate offline without uploading project manifests or contacting external services.

## Installation

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev,py310]"
pytest
ruff check .
```

## Usage

```bash
cs-vulncheck audit requirements.txt --advisories advisories.json
cs-vulncheck audit pyproject.toml --advisories advisories.json --output audit.json
```

Advisory database format:

```json
{
  "schema_version": 1,
  "advisories": [
    {
      "id": "CVE-2025-0001",
      "package": "example-package",
      "affected": "<2.4.1",
      "severity": "high",
      "summary": "Example security advisory.",
      "fixed_version": "2.4.1"
    }
  ]
}
```

The advisory file is an operator-provided data source. Keep it updated from trusted sources such as vendor advisories and official vulnerability databases.

## Important limitations

- VulnCheck does not fetch advisories or query external services.
- Only exact pinned versions can be conclusively compared in this release.
- Ranged, unpinned, direct-URL, and environment-dependent requirements may be reported as unresolved.
- A clean result means no match was found in the supplied advisory data; it does not prove that a project is vulnerability-free.
- Dependency resolution, transitive dependency analysis, and OS package auditing are outside the initial scope.

Only audit projects you are authorized to inspect. Protect manifests and reports as potentially sensitive software inventory.

## Project status

Version 0.1.0 — Alpha.

## License

MIT. See [LICENSE](LICENSE).
