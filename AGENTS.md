# LogBridge development guide

## Project scope

LogBridge is an offline-first, vendor-agnostic Universal Log Pre-processing Framework inspired by SIH26156. The v0.2.0 release provides a standardized event model, UFW, OpenSSH, and Nginx parsers, and a file-based CLI with optional SQLite storage, verification, and search. The v0.3.0 release adds a local API, investigation dashboard, offline API documentation, and browser-based file import. The v0.4.0 release adds UDP and TCP collection, session monitoring, and observed source provenance. AI and other live transports are outside this release.

## Architecture

- `src/logbridge/event.py` defines the source-independent event model and its JSON representation.
- `src/logbridge/parsers/` defines the parser interface and the UFW, OpenSSH, and Nginx implementations. `src/logbridge/normalization.py` handles shared field conversions independently of field extraction.
- `src/logbridge/parsers/definition.py` validates bounded, versioned JSON definitions. `src/logbridge/parsers/declarative.py` executes explicit mappings and retains unresolved source evidence. `src/logbridge/parsers/registry.py` merges explicit directory definitions with CLI built-ins. Browser imports never read a parser directory.
- `src/logbridge/cli.py` handles argument parsing, streams input files, and owns signal handling and diagnostics for the standalone collector.
- `src/logbridge/collector.py` receives UDP datagrams and provides a bounded queue and single parser and database writer shared by the live transports.
- `src/logbridge/tcp_collector.py` manages concurrent TCP clients, idle timeouts, and queue backpressure. `src/logbridge/tcp_framing.py` extracts complete payloads from a byte stream before parsing.
- `src/logbridge/collector_storage.py` commits the original message bytes and the receiver's observations with the digested event. Keep sender metadata separate from claimed log fields and from browser import provenance.
- `src/logbridge/collection_monitor.py` records session lifecycle and aggregated diagnostic codes. Link session IDs to events in the same transaction as transport provenance. `src/logbridge/collection_queries.py` derives stale sessions from saved heartbeats and groups accepted messages by observed IP and transport. Labels remain separate from evidence. `src/logbridge/collection_api.py` exposes these views to the dashboard.
- `src/logbridge/batching.py` buffers a bounded window without holding a transaction. Flush before publication. Keep each transport batch and session acceptance checkpoint atomic. Browser import and reprocessing retain their own whole-operation transactions.
- `src/logbridge/event_index.py` maintains disposable search columns from original event JSON. All event writers use `storage.insert_events` within their transaction. Keep read paths migration-free and check projection completeness within the same snapshot as queries and statistics. See [storage measurements](docs/evaluation/performance-optimization.md).
- `src/logbridge/storage.py` stores serialized events and SHA-256 digests and handles read-only lookups.
- `src/logbridge/records.py` validates single text records for declarative parsing and discovery. The auto registry signals eligible zero matches with `UnrecognizedFormat`. Keep ambiguous matches, known partial layouts, parser failures and transport errors outside discovery. Never decide eligibility from diagnostic text.
- `src/logbridge/fingerprint.py` hashes versioned structure without assigning field meanings. Change the fingerprint version when rules change. `src/logbridge/unknown_storage.py` stores original bytes and provenance separately from events, atomically updating group counts, sample limits and eviction accounting. Only opted-in file and collector writers use it. Keep browser imports independent. See [discovery storage](docs/unknown-records.md).
- `src/logbridge/tabular.py` bounds single-record CSV decoding and validates operator-supplied headers. Keep these interpretations separate from fingerprint v1. Only confirmed schema v2 flow detectors participate in automatic selection. Explicit-only definitions still validate width, quoting and required values during direct use and historical review.
- `src/logbridge/unknown_analysis.py` uses the v1 token stream and a read-only group snapshot. Count evidence by distinct record body. Keep observations separate from semantic mappings and parser definitions. Preserve fingerprint compatibility when sharing tokenizer code.
- `src/logbridge/structural_groups.py` compares retained profiles without rewriting v1 identities. Family evidence can supply separate optional candidates and veto required keys. Never assign targets from related records, rewrite historical references or bypass approval. `unknown_queries.variant_report` must fall back to local evidence when comparison limits are exceeded. Representative retention uses the same transaction and capacity as latest retention. Reproduce [the comparison](docs/evaluation/structural-groups.md) with `benchmarks.real.structural` and keep the two earlier benchmarks unchanged.
- `src/logbridge/mapping_evidence.py` aggregates validation counts over distinct aligned values during opt-in analysis. Share validators with the parsers through `normalization.py`. Preserve the default Stage 3 output and fingerprint version.
- `src/logbridge/field_aliases.py` defines whole-name aliases. Keep typed Zeek evidence in the confirmed positional path. Numeric time requires explicit units and exact bounded conversion through `normalize_epoch`. Preserve old timestamp types and registry retry hashes. Reproduce [the semantic comparison](docs/evaluation/semantic-mapping.md) without changing original benchmark labels.
- `src/logbridge/candidate_mapping.py` consumes only analyzer reports. Keep `suggest_mappings` pure, require complete evidence, and resolve collisions across all eligible fields before returning suggestions. Never forward literals, source records, provenance or free-form warnings. Document the [mapping contract](docs/candidate-mapping.md) and label independent synthetic cases before evaluating changes. Keep the Stage 4A benchmark intact.
- `src/logbridge/mapping_validation.py` checks explicit draft roles with the same value checks as automatic suggestions. Require the complete source list and the current sample revision in `unknown_api.py`. Keep draft state inside `dashboard/mapping-editor.js`, guard navigation and abort obsolete validations. Never persist drafts or trust evidence supplied by the browser.
- `src/logbridge/parser_generation.py` builds confirmed schema v1 and v2 drafts using the in-memory CLI validator. `parser_testing.py` checks retained samples and bounded controls with the real engine. Revalidate mappings, revision and definition digest before previews. Keep drafts transient. Generation, testing and preview alone must never persist a parser. See [draft generation](docs/parser-generation.md).
- `src/logbridge/registration.py` binds a passing Studio test to a short-lived review token. Only explicit approval may save an inactive version. Rebuild and rerun the checks inside the same write transaction as the definition, approval and audit entries in `registry_storage.py`. Keep inspection read-only. Approval alone never enables ingestion. See the [registry contract](docs/registry.md).
- `src/logbridge/reprocessing.py` pins retained evidence and exact server-side previews. `reprocessing_storage.py` persists digested events, source metadata and batch history in one transaction. Keep sample identity independent of payload equality and retention lifetime. `reprocessing_api.py` and `dashboard/reprocessing.js` require explicit confirmation and separate acknowledgement of another definition. See [historical reprocessing](docs/reprocessing.md).
- `src/logbridge/activation.py` serializes confirmed changes against the expected revision. `registry_state.py` derives the active versions from append-only transitions. `registry_runtime.py` validates the exact approved bytes and builds immutable snapshots for CLI files, browser previews and collectors. Keep registered parser provenance inside new digested events. Never mutate historical payloads or implicitly prefer one detector over another.
- Collectors refresh selection at heartbeat boundaries. On reload failure reject records and report a safe code until recovery. Check the pinned browser preview revision under the commit lock.
- `src/logbridge/search.py` provides reusable read-only filters, ordering, pagination, and counts.
- `src/logbridge/api.py` serves the optional loopback API and dashboard.
- `src/logbridge/unknown_queries.py` projects discovery snapshots for `unknown_api.py` and Parser Studio. Cache only bounded summaries keyed by retained sample revision. Restrict raw text to deliberate sample and single-event preview requests. Keep provenance behind the samples request. Never forward stable literals in discovery summaries. Check revision changes before showing new evidence. Keep structural and semantic decisions in Python and render untrusted text through safe DOM APIs.
- `src/logbridge/import_api.py` enforces same-origin and CSRF checks on import mutations and bounds the upload stream. `src/logbridge/imports.py` shares parser selection with the CLI, caches expiring previews in memory, and commits event payloads, digests, and import provenance in one SQLite transaction. Read provenance from the import tables independently of the saved event JSON.
- `src/logbridge/dashboard/` contains local CSS and JavaScript assets. Render stored log content as text and keep dashboard requests same-origin.
- `src/logbridge/swagger_ui/` packages the pinned Swagger UI distribution files and their license notices. Serve the OpenAPI document and UI assets from the same origin and keep the remote validator disabled.
- `src/logbridge/__main__.py` delegates `python -m logbridge` to the same entry point as the installed `logbridge` command.
- `datasets/samples/` contains synthetic UFW, OpenSSH, Nginx, declarative and unknown-format records for examples and tests.
- `tests/` covers behavior through public entry points using pytest.
- `pyproject.toml` is the source of truth for package metadata, dependencies, and pytest and Ruff settings.

As the framework grows, keep source ingestion, parser selection and execution, normalization, semantic validation, and provenance independently testable. Keep vendor-specific adapters separate from core contracts and keep processing logic callable independently of the CLI.

## Development standards

- Write small, focused modules with type hints and docstrings for public interfaces. Document assumptions that affect the meaning of log data.
- Prefer the standard library and keep runtime dependencies minimal. Core processing must work without network access.
- Preserve original log bytes and source metadata separately from derived output. Maintain traceability from normalized events to their source records and transformations.
- Represent missing fields explicitly or omit them according to the schema. Never fabricate values. Document any derivation and preserve its provenance.
- Add automated tests for each core feature. Cover malformed input and missing fields when adding log processing. Use synthetic fixtures and keep sensitive logs, captures, and credentials out of Git.
- Run `make test` and `make lint` before submitting changes. Use `make install` to set up the development environment.
- After each successfully verified implementation stage, review the intended files and create a descriptive local commit in the existing `.git-local` repository. Verify the commit and working tree. Release tags and remote pushes each require separate explicit authorization.

## Long-term objectives

- Normalize heterogeneous security logs into a consistent, vendor-agnostic representation.
- Support adaptive parser generation for unfamiliar log formats and validate generated parsers before use.
- Verify semantic integrity so transformations preserve the meaning of source events and expose uncertainty.
- Record provenance so analysts can reconstruct how each result was produced and verify it against the original evidence.
