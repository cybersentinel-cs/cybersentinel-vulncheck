# Changelog

All notable changes to CyberSentinel VulnCheck are documented here.

## [Unreleased]

### Added
- Opt-in CyberSentinel Integration Report v1.0 export for confirmed advisory matches and unresolved dependencies.
- Optional analyst-assigned case ID and source artifact provenance in integration exports.
- Content-addressed local advisory cache with immutable SHA-256-named snapshots.
- Cache verification command to detect modified or corrupted advisory snapshots.
- Explicit advisory freshness policies for validation and dependency audits.
- Stale-database detection based on timezone-aware retrieval timestamps.
- Fail-closed audit behavior when a configured maximum advisory age is exceeded.
- Advisory database provenance metadata with source, HTTPS source URL, retrieval/publication timestamps, and exact-file SHA-256 digest.
- Advisory database validation command and provenance fields in audit reports.
- Validation for timezone-aware ISO-8601 provenance timestamps.

## [0.1.0] - 2026-12-26

### Added
- Local requirements.txt and pyproject.toml dependency parsing.
- Offline JSON advisory database validation.
- Exact-version matching against PEP 440 affected-version ranges.
- Unresolved findings for dependencies without exact pins.
- Explainable JSON reports, CLI, documentation, automated tests, and CI.
