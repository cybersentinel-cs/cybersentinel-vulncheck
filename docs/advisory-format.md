# Local Advisory Database Format

VulnCheck consumes an operator-managed JSON file. It does not download or refresh advisory data.

Top-level fields:

- `schema_version`: integer, currently `1`.
- `metadata`: optional provenance object. When present, `source` is required; `source_url` must use HTTPS; `retrieved_at` and `published_at` must be ISO-8601 timestamps with a timezone.
- `advisories`: array of advisory objects.

VulnCheck computes the SHA-256 digest of the exact local database bytes and includes it, the file name, source metadata, and advisory count in audit reports. Use `cs-vulncheck validate-advisories advisories.json` to validate the schema and inspect this provenance before auditing.

Metadata is supplied by the operator and is not independently authenticated. VulnCheck does not download, refresh, or trust remote sources automatically.

Each advisory requires:

- `id`: CVE, GHSA, or another stable advisory identifier.
- `package`: normalized package name.
- `affected`: PEP 440 version specifier, such as `<2.4.1` or `>=1.0,<1.5`.
- `severity`: `critical`, `high`, `medium`, `low`, or `info`.
- `summary`: short explanation.
- `fixed_version`: optional remediation version.

Example:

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

The operator is responsible for obtaining advisory data from trusted sources and recording its provenance, retrieval date, and update cadence.
