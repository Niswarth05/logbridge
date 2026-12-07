# LogBridge development guide

## Project scope

LogBridge is an offline-first, vendor-agnostic Universal Log Pre-processing Framework inspired by SIH26156. The v0.2.0 release provides a standardized event model, UFW, OpenSSH, and Nginx parsers, and a file-based CLI with optional SQLite storage, verification, and search. Dashboards, AI, and live log collection are outside this milestone.

## Architecture

- `src/logbridge/event.py` defines the source-independent event model and its JSON representation.
- `src/logbridge/parsers/` defines the parser interface and the UFW, OpenSSH, and Nginx implementations. `src/logbridge/normalization.py` handles shared field conversions independently of field extraction.
- `src/logbridge/cli.py` handles argument parsing, streams input files, and reports per-record failures.
- `src/logbridge/storage.py` stores serialized events and SHA-256 digests and handles read-only lookups.
- `src/logbridge/search.py` provides reusable read-only filters, ordering, pagination, and counts.
- `src/logbridge/__main__.py` delegates `python -m logbridge` to the same entry point as the installed `logbridge` command.
- `datasets/samples/` contains synthetic UFW, OpenSSH, and Nginx records for examples and tests.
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

## Long-term objectives

- Normalize heterogeneous security logs into a consistent, vendor-agnostic representation.
- Support adaptive parser generation for unfamiliar log formats and validate generated parsers before use.
- Verify semantic integrity so transformations preserve the meaning of source events and expose uncertainty.
- Record provenance so analysts can reconstruct how each result was produced and verify it against the original evidence.
