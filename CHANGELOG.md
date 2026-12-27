# Changelog

All notable changes to CyberSentinel VulnCheck are documented here.

## [Unreleased]

### Added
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
