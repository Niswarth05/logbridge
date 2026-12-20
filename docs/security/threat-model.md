# LogBridge local threat model

Stage 7B.3 covers the CLI, two Syslog listeners, SQLite, the loopback API, dashboard, Swagger and Parser Studio. The intended deployment is a single operator on a private machine. The goals are to preserve evidence, require deliberate state changes, minimize unintended disclosure and keep work bounded when processing unfamiliar data.

## Trust and authority

**Trusted for operation** — the OS, clock, filesystem and SQLite implementation, installed code and assets, Python environment, browser profile, operator and processes allowed to reach the local service. The operator chooses the database, parser directory, listener bindings and output locations. A writable installation, shared directory or compromised account breaks this model. Open only databases whose origin and filesystem permissions you trust. The application does not isolate arbitrary SQLite schemas.

**Untrusted data** — all input bytes, claimed hostnames, addresses, timestamps, unknown samples, filenames, keys, labels, review notes, parser definitions and HTTP arguments. Even data previously stored, normalized or approved can contain misleading text. External websites are outside the trust boundary.

All local clients share one authority. There are no user accounts, roles or independent approver identities. Anyone with local service access can request a CSRF token and act as the operator. Registration, activation and reprocessing checks establish workflow consistency and intent within this trust model. Audit entries cannot establish the identity of a human reviewer.

## Data flows and decisions

| Boundary | Decision and protection | Residual risk |
|---|---|---|
| Local file → parser | A bounded reader isolates UTF-8 lines. Explicit selection invokes the chosen parser. Auto selection requires one matching detector. Only opted-in, eligible zero matches enter separate discovery storage. | Text can be plausible and false. Rejected lines are usually unavailable for later analysis. |
| UDP/TCP → collector | Default to 127.0.0.1:1514. Preserve accepted payload bytes separately from normalized values. Record peer, transport and reception time separately from claims in the message. Frame before decoding. Use bounded queues and a single writer per collector. | Plaintext, relays, spoofed UDP addresses, packet loss, duplicates and connection pressure. No end-to-end persistence acknowledgement. |
| Browser → API | The CLI binds 127.0.0.1 with proxy headers and access logging disabled. Check Host, browser origin metadata and mutation token. Serve named assets locally. The configured database path stays server-side. | Local software can supply its own headers. A hostile extension or a same-origin script can access operator data. |
| Upload → preview → import | Reserve a slot, bound the stream, check text and encoding, never unpack archives. Treat the filename as display metadata. Hold exact normalized payloads server-side. Confirm duplicates explicitly. Check file digest history and parser revision under the commit lock. | Preview and final events contain private text. Restart or expiration loses pending work. Identical bytes may be deliberately imported again. |
| Evidence → Studio | Validate retained bytes before reading them. Treat group relationships, keys, literals, types and candidate roles as evidence requiring review. Use current revisions, server validation, real parser tests and bounded comparison controls. | Repetition, biased samples or false labels can mislead a reviewer. A cached group summary is not a fresh integrity scan. |
| JSON → parser execution | Validate strict schema v1/v2, typed mappings, detection and extraction limits. Use fixed operations. No executable rules, templates or user regex. A directory is an explicit CLI trust decision independent of Studio approval. Protect built-in IDs and reject ambiguous matches. | An approved rule can still be semantically wrong or conflict with a later format. Exported literals can identify the source. |
| Test → register → activate | Check the short-lived server review receipt, approval, warning acknowledgement and rebuilt test under a writer lock. Register an immutable inactive version. A separate confirmed transition checks the expected revision. Validate the approved bytes, digest and history before use. | Activation affects subsequent selections. Existing file runs pin a snapshot. Collectors refresh at heartbeats and reject on failed refresh. Rollback cannot repair old events. |
| Historical samples → new events | A server preview binds selected sample identities and bytes to the active definition. Recheck selection and evidence on confirmation. Skip prior work for the same definition and require explicit acknowledgement for a different definition. Write events, links and history together. | Reprocessing creates additional sensitive copies that can survive sample eviction. Preview expiration or changed evidence requires a new review. |
| Writers → SQLite → inspection | Bind data parameters. Choose SQL fragments from fixed application logic. Use read-only connections for lookup and query. Commit event JSON, digest and projection together with applicable provenance. Only publish accepted work after commit. | Writers compete for a lock. Disk exhaustion, lost uncommitted work and a malicious local database writer remain possible. |

See the [registry](../registry.md), [parser contract](../parser-definitions.md), [discovery](../unknown-records.md), [reprocessing](../reprocessing.md) and [batch guarantees](../evaluation/performance-optimization.md) for lifecycle details.

## Integrity boundaries

- **Event** — SHA-256 covers the exact UTF-8 JSON saved at ingestion, including the raw log and any embedded parser references. The JSON Lines separator is excluded. `verify` hashes the stored string before decoding. Retrieval alone does not verify it. Legacy rows without a digest stay unverifiable.
- **Sample** — SHA-256 covers the retained record bytes. Reading actual sample content checks those bytes, including comparison and review controls. An ordered sample-ID revision tracks retention changes. A structural fingerprint describes shape. Neither substitutes for a content check.
- **Import and transport** — the import digest describes the whole original upload. Verifying one event does not reconstruct or verify the file. Transport BLOBs, session counters, labels, external provenance rows, timestamps in separate tables, search projections and history are outside the event digest.
- **Parser and audit** — a definition digest identifies exact approved bytes. The registry checks approval and transition consistency. Audit summaries retain decisions, identifiers and counts. Keep free-form notes and labels free of secrets. The database contains no independent signed audit trail.

A person with write access can replace both data and digests or restore an older consistent snapshot. A match cannot establish origin, completeness, freshness, semantic correctness or absence of deletion. Protect independent backups and investigate discrepancies before continuing.

## Disclosure and availability

Raw records flow to authorized local inspection, event JSON, import previews and deliberate sample or parser previews. Field names and filters can also reveal sensitive data. The dashboard uses text nodes and local assets. It does not save drafts or raw records to Web Storage. The OS, browser history, clipboard, redirected output, process memory and backup tools have separate lifetimes.

Per-operation limits reduce memory and scheduling pressure. They do not impose global quotas, guarantee fair access or prevent a local process from exhausting disk, connections or CPU. Monitor free space, dropped counts, failed writes and heartbeat age. Keep authentication, role separation, TLS and database encryption as separate future work. Follow the [operator guide](../../SECURITY.md) and [control review](security-review.md).
