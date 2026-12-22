# Changelog

## 0.6.0 — 22 December 2026

- Endpoint review now checks whether independent labels can distinguish source and destination addresses and ports across the complete sample set. Indistinguishable roles give a partial result, CLI exit 3 and a separate risk acknowledgement in Studio. Existing approvals retain their original assessments. See the [unchanged-cohort replay](docs/release-readiness-0.6.0.md#endpoint-evidence-replay).
- Added [independent semantic validation](docs/semantic-validation.md) for local declarative parsers. The CLI compares hand-labeled records against normalized events and returns field-level decisions, coverage counts and explicit incomplete results. Existing parser definitions remain compatible.
- Integrated independent comparisons into Parser Studio. New registrations rerun the checks on the server, block semantic failures and require explicit acknowledgement when evidence is incomplete. Approval summaries retain coverage, digests and risk decisions. Historical approvals remain valid.
- Added a synthetic benchmark for eight semantic faults and incomplete evidence, including reversed endpoints that pass structural tests.
- Fixed a registration retry that could discard a failed final comparison. A failed check on the current receipt now requires a passing retest during the review window. Oversized decoded expectation files consistently return HTTP 413.
- Added an [external evaluation and release check](docs/release-readiness-0.6.0.md), review timing probe and updated [Parser Studio screenshots](docs/screenshots.md#independent-validation). See the [release notes and upgrade steps](docs/release-notes-0.6.0.md).

### Maintenance included since v0.5.0

- OpenSSH parser `0.1.2` accepts one or more ASCII spaces or horizontal tabs between authentication fields. Matching incomplete attempts stay out of unknown discovery. Raw text and previously stored events remain unchanged. The [Stage 7A replay](docs/evaluation/real-world-evaluation.md#openssh-maintenance-replay) recovered the missed invalid-user attempt.
- Parser Studio explains the limits of type checks and sample tests during mapping, testing and approval. [Swapped IP roles](docs/parser-generation.md#checking-endpoint-direction) can pass structural checks. Use independent labels to test direction.
- Added HTTPX2 to the optional API test dependencies for current Starlette TestClient support. CLI and server runtime dependencies are unchanged.

## 0.5.0 — 21 December 2026

[Release notes and upgrade steps](docs/release-notes.md) · [Apache License 2.0](LICENSE) · [Third-party notices](NOTICE)

- Added bounded JSON parsers. Schema v1 supports delimited and key-value records. Schema v2 supports reviewed CSV, TSV and pipe columns, including explicit-only selection. Added CLI validation, testing, listing and `--parser-dir`.
- Added opt-in `--retain-unknown` for automatic CLI and collector ingestion. Store eligible unmatched records with provenance and SHA-256 separately from events. Compare structural variants, choose a retention policy and inspect mapping suggestions supported by distinct samples.
- Added Parser Studio for discovery, header-assisted and manual mapping, server validation, draft generation, testing and review. Added immutable registered versions, separate activation, rollback, process refresh and linked historical reprocessing.
- Added indexed event search and bounded transactional batches. Collectors default to 25 events or 10 ms. Files default to individual durable writes. The first event writer backfills search fields without changing earlier payloads or recorded digests. [Measurements and trade-offs](docs/evaluation/performance-optimization.md)
- Hardened local HTTP, browser responses, request limits, file permissions, diagnostics and retained-sample digest checks. All CLI file parsers now enforce 64 KiB including line endings. The API extra requires AnyIO 4.14.2 or later within major version 4.
- Added reproducible evaluation reports, a synthetic `make demo`, package smoke checks, deployment guidance and a local release-readiness report. Historical logs and real evaluation datasets remain outside the packages.

## 0.4.0

- Added loopback-first UDP and TCP Syslog collection with automatic or explicit parser selection. TCP supports LF, CRLF, and octet-counted framing, bounded concurrent connections, idle timeouts, and backpressure. Both collectors bound message sizes and queues and drain complete queued records during graceful shutdown.
- Added persisted collector sessions with heartbeats, counters, failure codes, and bounded diagnostics. The API and Sources page show session state, observed peers and labels, active TCP connections, parser and transport counts, and recent activity. Event filters and the inspector expose collection and transport provenance.
- Commit accepted events, their SHA-256 digests, original payload bytes, observed sender and reception details, and session links in one SQLite transaction. Write failures stop collection and preserve earlier commits. Schema updates preserve historical event JSON and digests.
- Updated OpenSSH parser to revision `0.1.1` for the exact `sshd-session` tag observed in OpenSSH 10.6p1. Startup, connection, and session notices remain unsupported. In the isolated Kali lab, each transport detected two actual OpenSSH authentication attempts and two Nginx 1.30.4 access records, with all eight digests verified. Real UFW validation remains pending, with synthetic parser and collector coverage in place.
- Plaintext transports provide no sender authentication or encryption. UDP can lose, duplicate, or reorder messages, and TCP acknowledgments cover transport delivery only. Collection persistence is confirmed locally after a successful SQLite commit.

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
