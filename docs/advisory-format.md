# Local Advisory Database Format

VulnCheck consumes an operator-managed JSON file. It does not download or refresh advisory data.

Top-level fields:

- `schema_version`: integer, currently `1`.
- `advisories`: array of advisory objects.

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
