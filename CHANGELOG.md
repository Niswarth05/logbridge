# Changelog

## 0.2.0

- Added optional SQLite storage for normalized events with `parse --db` and read-only retrieval by event ID with `get`. Retrieval returns the same event JSON emitted during ingestion.
- Added read-only `verify` to compare saved event JSON against the SHA-256 digest recorded at ingestion. Legacy events remain retrievable and report a missing digest. Ingestion upgrades legacy schemas and records digests for new events.
- Added read-only `search` with combined parser, network, outcome, HTTP status, action, event type, and time filters. Results support deterministic pagination, and `--count` counts matches across all pages.
- Kept parser revisions independent of the package release version. The UFW, OpenSSH, and Nginx parser revisions remain at `0.1.0`.

## 0.1.0

- Introduced the normalized event model with raw-log preservation, parser provenance, and validation warnings.
- Added UFW firewall, OpenSSH authentication, and Nginx combined-log parsers with JSON Lines output and per-record automatic format detection.
