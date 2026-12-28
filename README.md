# CyberSentinel VulnCheck

**CyberSentinel VulnCheck** is a local dependency vulnerability auditing toolkit. It compares dependency manifests with an advisory database supplied by the operator.

## Initial capabilities

- Parse pinned Python dependencies from `requirements.txt` and `pyproject.toml`.
- Load a local JSON advisory database with optional source provenance.
- Record the advisory database SHA-256 digest, source, source URL, retrieval timestamp, and publication timestamp in reports.
- Validate advisory data and provenance before using it in an audit.
- Evaluate advisory freshness against an explicit maximum age policy.
- Match exact dependency versions against affected-version specifiers.
- Report affected and unresolved dependencies with severity and remediation metadata.
- Export structured JSON results, with an optional normalized CyberSentinel Integration Report v1.0 alongside the native audit report.
- Operate offline without uploading project manifests or contacting external services.

## Installation

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Usage

```bash
cs-vulncheck audit requirements.txt --advisories advisories.json
cs-vulncheck audit pyproject.toml --advisories advisories.json --output audit.json
cs-vulncheck audit requirements.txt --advisories advisories.json --output native-audit.json --integration-output case-audit.json --case-id CASE-2026-001
```

Require a recent advisory database before running an audit:

```bash
cs-vulncheck audit requirements.txt --advisories advisories.json --max-advisory-age-days 30
```

Create an immutable, content-addressed local snapshot of a validated advisory database:

```bash
cs-vulncheck cache-advisories advisories.json --cache-dir ./advisory-cache
cs-vulncheck verify-cache ./advisory-cache/<sha256>.json
cs-vulncheck audit requirements.txt --advisories ./advisory-cache/<sha256>.json
```

The cache filename is the SHA-256 digest of the exact database bytes. Repeated imports of identical bytes reuse the same entry; changed databases create a separate snapshot. Verification checks that the content still matches its digest-named file. Cache creation is local and never downloads or refreshes data.

Validate a local advisory database and inspect its provenance:

```bash
cs-vulncheck validate-advisories advisories.json
cs-vulncheck validate-advisories advisories.json --max-age-days 30
```

When a maximum age is supplied, the database must contain a timezone-aware `retrieved_at` timestamp. Validation returns exit code 1 for stale data. An audit refuses to proceed with stale data and returns an error. Without an age policy, freshness is reported as unknown or not evaluated; no network request is made.

Advisory database format (provenance metadata is recommended):

```json
{
  "schema_version": 1,
  "metadata": {
    "source": "OSV",
    "source_url": "https://osv.dev/",
    "retrieved_at": "2026-12-27T12:00:00Z",
    "published_at": "2026-12-26T08:00:00Z"
  },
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

The advisory file is an operator-provided data source. Keep it updated from trusted sources such as vendor advisories and official vulnerability databases. Use `--integration-output` to export normalized advisory matches and unresolved dependency observations; `--case-id` associates the export with an analyst-assigned case. The native report remains unchanged. Advisory database SHA-256 provenance is retained on its source artifact reference.

## Important limitations

- VulnCheck does not fetch advisories or query external services; all advisory data remains operator-supplied and local.
- Provenance fields are operator assertions, not cryptographic proof that a source published the data.
- Freshness checks only evaluate the operator-supplied retrieval timestamp; they do not independently verify when a source was updated.
- Only exact pinned versions can be conclusively compared in this release.
- Ranged, unpinned, direct-URL, and environment-dependent requirements may be reported as unresolved.
- A clean result means no match was found in the supplied advisory data; it does not prove that a project is vulnerability-free.
- Dependency resolution, transitive dependency analysis, and OS package auditing are outside the initial scope.

Only audit projects you are authorized to inspect. Protect manifests and reports as potentially sensitive software inventory.

## Project status

Version 0.1.0 — Alpha.

## License

MIT. See [LICENSE](LICENSE).
