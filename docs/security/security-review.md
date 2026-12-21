# Defensive security review

Stage 7B.3 · 20 December 2026 · LogBridge 0.5.0.dev0 · parent `6a72584`

The review covered the local application and its handling of untrusted data. It combined source inspection, synthetic regression tests with disposable databases, offline browser checks and replay of the existing verified benchmark corpus. The findings below describe implementation gaps and their potential impact. No incident or compromise is inferred. See the [trust boundaries](threat-model.md) and [deployment, backup and disclosure guidance](../../SECURITY.md).

## Confirmed gaps and changes

| Previous behavior and impact | Change and verification |
|---|---|
| SQLite and CLI definition export creation inherited the process umask. A permissive account could expose original logs or definition literals to other local users. | Create new files exclusively with mode 0600 on POSIX. Reopen databases with SQLite `mode=rw`. Preserve existing modes. Tests use umask 000, check CLI, import and both transport paths, inspect journal/WAL/SHM and verify an existing 0640 file stays unchanged. |
| The static mounts served directory contents. An accidentally colocated database or unrelated asset could become reachable over HTTP. The Swagger package glob also included extraneous files. | Publish only named assets, reject symlink entries, enumerate Swagger package data. Test unlisted scripts, a synthetic database and a symlink in temporary asset directories. Trust the installed package and its owner. |
| Browser origin checks on reads and security headers varied by route. The Host pattern allowed invalid port numbers. | Check a single local Host with a valid optional port. Apply browser origin checks to API reads except health. Apply security headers to application successes and errors. Test the dashboard, API, docs, static resources and rejected requests. |
| Repeated parameters, duplicate JSON properties on label and import writes, unused query arguments, body-length disagreement and bodies on cancellation could produce ambiguous requests. | Reject these cases before mutation. Cap query strings at 8 KiB. Test wrong methods, malformed requests, cross-origin requests and missing tokens across the mutation surface. |
| Built-in file parsing could allocate an entire unterminated line. The HTTP launcher relied on server defaults for concurrent work. | Apply the same bounded reader to all file parsers. Consume an oversized line in chunks, reject it once and process the next line. Set Uvicorn concurrency and backlog limits. |
| Hidden Unicode direction controls could mislead a reviewer. SQLite error text could include private trigger messages. | Display control escapes in shared dashboard text nodes and for nonprintables in terminal `get` and `search`. Warn when copying hidden controls. Keep stored and piped event JSON exact. Use SQLite error names and escape CLI diagnostics. Test HTML-like input, directional controls, trigger errors and an unexpected application exception. |
| Studio could decode changed samples or comparison controls without checking their saved digest. Representative eviction could base a deletion on damaged evidence. | Check the original bytes before decoding or using a cached shape for representative selection. Return a sanitized 409 on damaged Studio evidence. Test damaged local and control records, blocked approval and rollback of sample insertion, counters and eviction with a warm cache. |

## Controls retained and checked

**HTTP.** The supported launcher binds 127.0.0.1. It ignores proxy headers and disables access logs. No CORS access is enabled. A sensitive read can omit Origin for local clients. When supplied, Origin must match the request scheme and Host exactly. Fetch Metadata, when present, must indicate same-origin or direct navigation. Mutations require the matching Origin, a single server-issued `X-LogBridge-CSRF` token checked with a constant-time comparison, and same-origin Fetch Metadata when supplied. The token is shared within one server process. See [OWASP's CSRF guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html). The route matrix in [test_security.py](../../tests/test_security.py) enumerates mutating methods from OpenAPI for imports, source labels, Studio, registry and reprocessing. Successful workflows are covered separately.

**Browser.** Application responses request `no-store`, `nosniff`, same-origin resource policy, no referrer and frame denial. CSP limits scripts, styles and connections to self, blocks base changes, objects and frames, and restricts form submissions to self. The docs page also permits data images. Permissions Policy disables camera, microphone, geolocation, payment and USB. No remote validator, CDN or web storage is required. Only copy original evidence deliberately. Escape sequences are a presentation aid. Visually similar Unicode and literal escape strings can still be confusing.

**SQLite.** Values use bound parameters. Dynamic table names and query fragments come from application choices such as transport and filter presence. Read paths use `mode=ro` without schema migrations. Startup selects the path. Query parameters cannot choose another file. New databases rely on a trusted directory. No global umask change, forced WAL mode or reduced synchronous setting was introduced. Tests check synchronous level at least FULL on the tested builds. Writers use transactions for payloads, SHA-256, projections and associated provenance. The legacy registry rebuild has a scoped foreign-key exception with a consistency check. Browser uploads stream to bounded memory without writing a user-named temporary file. SQLite may use temporary space and sidecars. Protect the parent directory and OS temporary storage.

**Parser lifecycle.** The validator accepts regular, nonsymlink JSON definition files and rejects duplicate keys, unknown operations, unsupported versions and built-in replacements. V1 uses literal detection. V2 uses approved tabular operations with explicit-only or restricted automatic selection. Epoch conversions require explicit units, bounded decimal widths, at most six fractional digits for seconds and an in-range result. Registration checks approval and replays the validated test inside the write transaction. Activation uses expected revisions, immutable versions and append-only transitions. Reprocessing rechecks evidence, definition and prior links under lock. Same-definition repeats skip existing work. Neither review nor activation automatically rewrites history.

## Limits and failure behavior

| Area | Defaults and ceilings |
|---|---|
| API | Uvicorn concurrency 64 and backlog 128. Body reader deadline 30 s. Check declared size and actual stream. Event and collection pages up to 100, group pages 20, sample pages 4, registry and reprocessing history pages 50. |
| Import | Two upload slots. 10 MiB max, reducible via `LOGBRIDGE_UPLOAD_LIMIT_BYTES`. UTF-8 text, binary controls rejected, no archive extraction. Display name up to 255 printable characters. 10,000 records, 64 KiB per line. Up to 20 preview events within 512 KiB of serialized sample data and 100 errors. Commit body 1 KiB, label body 2 KiB. |
| Studio and historical review | Studio requests up to 16 KiB and draft responses up to 512 KiB. Review receipt lifetime 15 min. Registry transitions and reprocessing requests up to 4 KiB. Reprocessing allows two concurrent preparations and 8 MiB per batch. Import and reprocessing each have a separate cache of up to 8 previews with a 32 MiB payload budget and 10 min lifetime. |
| File and collectors | Files up to 64 KiB per line including terminator. Default 8 KiB per UDP datagram or TCP payload, queue 256, 16 active TCP clients and 30 s idle timeout. Full queues drop UDP or pause TCP reads. Retain up to 500 recent diagnostic entries. |
| Transactions | File writes default to one event. Collectors default to 25 events or 10 ms. Configurable to 100 events and 1,000 ms. Flush file staging around 8 MiB. Publish after commit. Shutdown drains admitted work. Failed writes stop collection and count failed persistence separately from queue loss. |
| Discovery | Default 128 groups × 5 samples, maximum 256 × 16. Up to 256 cached retention profiles and 256 discovery summaries per instance. Structural comparison considers at most 4,096 samples, 4 MiB of additional bytes and 256 shapes, falling back to local evidence on overflow. |
| Definitions | 64 KiB each. Directory scan up to 256 entries and 64 definitions. Up to 64 active registered parsers. Up to 64 fields, columns or mappings, 8 extra detection literals, 128 entries per enum or translation table. |

These limits cover individual operations or accounted payloads. They exclude interpreter overhead, HTTP server buffers, extra browser copies and overall disk consumption. The API middleware cannot control protocol errors handled before ASGI dispatch. Uncommitted work can be lost on abrupt termination. See [persistence semantics](../evaluation/performance-optimization.md#transaction-boundaries).

## Dependency and asset review

- The core has no runtime dependency outside Python's standard library. The build requires setuptools ≥64. The optional API uses FastAPI 0.165.2, Pydantic 2.14.4, Uvicorn 0.55.0 and AnyIO 4.16.0 in the tested environments. Test tooling used pytest 9.1.1, Ruff 0.17.6 and HTTPX 0.29.0. Version ranges are in [pyproject.toml](../../pyproject.toml).
- Other tested Python packages were annotated-doc 0.0.7, annotated-types 0.8.0, certifi 2026.11.20, click 8.5.1, h11 0.16.0, httpcore 1.0.9, idna 3.21, iniconfig 2.3.1, opentelemetry-api 1.46.1, packaging 26.3, pluggy 1.6.0, pydantic-core 2.50.5, Pygments 2.21.0, Starlette 1.10.0, typing-extensions 4.16.0 and typing-inspection 0.4.5.
- The older Python 3.13 environment included AnyIO 4.12.1, covered by two advisories on [process-pool blocking](https://github.com/agronholm/anyio/security/advisories/GHSA-5p39-cfhj-2xmp) and [TLS hostname handling](https://github.com/agronholm/anyio/security/advisories/GHSA-82r6-8w77-94w6). The reviewed paths use local HTTP and thread workers. No exposure through these specific APIs was demonstrated. Constrained the existing transitive dependency to `anyio>=4.14.2,<5` in the API extra. Refresh old installations explicitly.
- Experimental `uv audit` 0.13.13 queried OSV using disposable scripts with public dependency pins. Both final resolutions reported 24 audited packages, zero vulnerabilities and zero adverse statuses. The tested environments contained 23 third-party runtime and test packages. The resolver includes transitive requirements. Package compatibility checks passed. Advisory checks require network access separate from offline operation.
- `npm audit` on an isolated lock for swagger-ui-dist 5.36.0 returned zero findings. The public archive matched the [recorded SHA-512](../../src/logbridge/swagger_ui/VENDOR.md). The bundle, CSS, favicon, LICENSE, NOTICE and bundled license text matched the archive byte-for-byte. An offline wheel build included all nine intended Swagger files and the updated API dependency constraint.
- These are point-in-time checks. The npm lock does not enumerate every component built into a distributed bundle. The OS, SQLite runtime, Python interpreter, build toolchain and external Selenium 4.31.1, Chromium and ChromeDriver 156.0.8078.129 were outside the dependency audit. No separate pip-audit result is claimed.

## Regression evidence

- Python 3.13.15 and 3.14.10 each passed **771 tests**. Each run emitted one Starlette HTTPX TestClient deprecation warning. Ruff lint and formatting passed. The suite includes historical databases with absent digests, read-only inspection, index fallback, failed transaction rollback, preview expiry, duplicate imports, registration, stale and invalid transitions, reprocessing and collector accounting.
- The focused mapping run passed 40 tests. Stage 4A had 3 correct suggestions and 8 correct abstentions. Stage 4B had 27 and 57 respectively. Neither recorded wrong suggestions or missed labels in those fixtures. The existing real-data, native-column, semantic (including the AWS example) and structural reports on both interpreters matched Stage 7B.2 after excluding engine fingerprints and resource measurements. These samples do not establish accuracy on unseen formats.
- Chromium passed with external requests blocked, including the local Swagger health request, dashboard, imports, HTML-like and direction-control text, editor, parser generation, registration, activation, rollback and historical review. Two collector sessions recorded five received, four accepted, one rejected and zero dropped. Historical review verified eight new events, skipped four duplicates and preserved ten earlier events and twelve retained observations. Restart restored both batches and their version links.
- The [backup procedure](../../SECURITY.md#back-up-and-restore) produced a separate snapshot from a synthetic Nginx database. SQLite integrity and foreign-key checks passed, the count was four and all four event digests verified.

### Performance against Stage 7B.2

The unchanged quick harness completed 34/34 cases on both `6a72584` and the final working tree. Synthetic seed 73, Python 3.14.10, one warm-up and three measured trials per case, 1,000 parsing records, 100 database rows, 100 observations per query and loopback delivery at 10 messages/s for two seconds. Per transport and version, 60 sent, 60 observed, 54 committed, six intentionally rejected, zero dropped. The [full Stage 7B.2 load sweep](../evaluation/performance-optimization.md) was outside this quick comparison.

| Median rate in records/s | Parent | Final quick run |
|---|---:|---:|
| Mixed parser | 46,905 | 51,476 |
| Registry hit with 25 custom parsers | 60,837 | 48,991 |
| Registry hit with 50 custom parsers | 58,403 | 47,654 |
| File, single durable write | 330 | 359 |
| Transport with provenance | 335 | 354 |
| Representative retention | 354 | 400 |

The 25- and 50-parser hits were 19.5% and 18.4% slower in the short run. A supplemental 10,000-record comparison measured +5.4% and −7.3% respectively. A 34% decline in the first zero-custom-parser miss trial also disappeared in that comparison. The registry, detection code and timed parser loop are unchanged. Results varied substantially with run timing. The remaining 50-parser difference is unresolved.

An initial transport result fell 24.6%. To check repeatability we alternated the working tree and archived parent source for two more storage/query runs per version before the final representative-retention change. Across those nine trials per version, file, active and transport rates changed by −1.6%, −3.2% and −0.2%. The transport slowdown did not repeat. The Stage 7B.2 batching and projection code and SQLite durability settings are unchanged.

In that same nine-trial comparison, median API p50 changed from 1.735 to 2.008 ms for recent events and 1.888 to 2.190 ms for suggestions. Stats and combined search changed by −1.8% and −1.1%. HTTP checks and response headers add per-request work. Reading actual discovery samples adds a digest check. These measurements do not isolate either cost. In the final quick run recent events and suggestions took 1.578 and 1.747 ms respectively. Treat the variation as a reason to repeat representative workloads on the deployment machine before setting latency budgets.

### Reproduce locally

Use an isolated environment with the API, development and API-test extras. Set `VENV` separately for each Python version. Choose unused output directories. The browser harness requires the local Chromium, ChromeDriver and Selenium installation. Use the already verified local datasets for the [offline evaluation commands](../evaluation/semantic-mapping.md).

```sh
make test
make lint
.venv/bin/python -m pytest -qs tests/test_candidate_benchmark.py tests/test_advanced_mapping.py::test_advanced_benchmark tests/test_semantic_mapping.py
make benchmark-performance-quick PERF_ARGS='--output dist/security-quick'
.venv/bin/python -m benchmarks.performance --quick --sections registry --counts 10000 --output dist/security-registry
/usr/bin/python3 tests/browser_dashboard.py --screenshots dist/security-browser
```

## Remaining risks

The service assumes local trust. There is no user authentication, role separation, encrypted log transport, at-rest encryption, signed evidence store or external audit ledger. These require separate design and deployment decisions. The operating system controls existing permissions and storage protection. Untrusted evidence can still mislead a reviewer, and a local writer can replace an event and its matching digest. Quotas, retention of normalized events and isolation from other local users remain operator responsibilities. The checks above are bounded regression evidence and carry no certification.
