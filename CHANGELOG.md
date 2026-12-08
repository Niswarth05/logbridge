# Changelog

## 0.3.0

- Added a local FastAPI backend for health, statistics, event queries, retrieval, digest verification, and parser metadata. Swagger UI 5.36.0, its licenses and notices, and the OpenAPI document are available offline from the installed package.
- Added an investigation dashboard with linked overview statistics, paginated event filters, HTTP status codes, a raw and normalized event inspector, and integrity checks.
- Added browser-based preview and confirmed import for mixed or explicitly selected UFW, OpenSSH, and Nginx logs. Preview provides record counts, validation warnings, and line-numbered errors. Commit saves the prepared events, their digests, and provenance in one SQLite transaction. Repeated commits are idempotent, and importing identical uploaded bytes again requires confirmation.
- Recorded the original filename, file SHA-256, import time, parser mode, result counts, and source line numbers separately from event JSON. Existing events, recorded digests, and CLI retrieval remain compatible.
- Restricted the server to loopback with local Host validation, same-origin and CSRF checks for import mutations, and bounded UTF-8 uploads and preview storage. Imports are limited to 10 MiB by default and previews expire after ten minutes. File-level duplicate detection covers browser imports. Digest verification checks the saved JSON against its recorded digest.

## 0.2.0

- Added optional SQLite storage for normalized events with `parse --db` and read-only retrieval by event ID with `get`. Retrieval returns the same event JSON emitted during ingestion.
- Added read-only `verify` to compare saved event JSON against the SHA-256 digest recorded at ingestion. Legacy events remain retrievable and report a missing digest. Ingestion upgrades legacy schemas and records digests for new events.
- Added read-only `search` with combined parser, network, outcome, HTTP status, action, event type, and time filters. Results support deterministic pagination, and `--count` counts matches across all pages.
- Kept parser revisions independent of the package release version. The UFW, OpenSSH, and Nginx parser revisions remain at `0.1.0`.

## 0.1.0

- Introduced the normalized event model with raw-log preservation, parser provenance, and validation warnings.
- Added UFW firewall, OpenSSH authentication, and Nginx combined-log parsers with JSON Lines output and per-record automatic format detection.
