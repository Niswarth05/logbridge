# LogBridge

LogBridge is a Universal Log Pre-processing Framework inspired by Smart India Hackathon problem statement SIH26156. Its long-term goal is offline, vendor-agnostic security log normalization with adaptive parser generation, semantic integrity verification, and forensic traceability.

Version 0.3.0 adds an investigation dashboard, a local HTTP API with offline Swagger UI, and browser-based file import with provenance. The CLI supports offline UFW, OpenSSH, and Nginx parsing, optional SQLite storage, SHA-256 verification, and read-only search. [Changelog](CHANGELOG.md)

## Getting started

Use Python 3.11 or newer, Git, and GNU Make. On Kali Linux, install the `python3-venv` package if virtual environment support is missing. In VS Code, select `.venv/bin/python` as the Python interpreter after installation.

```sh
make install
make test
make lint
make run
make run ARGS=--version
```

`make install` creates `.venv` and installs LogBridge in editable mode with pytest and Ruff. Make uses the virtual environment directly. To use the installed `logbridge` command in your shell, activate the environment with `source .venv/bin/activate`.

The core CLI runs offline with the Python standard library. The dashboard and API use the optional `api` extra. To install offline, point pip at a local wheelhouse containing the build and selected optional dependencies and their transitive dependencies for your Python version and platform.

```sh
PIP_NO_INDEX=1 PIP_FIND_LINKS=/path/to/wheelhouse make install
```

## Parse a UFW log file

Activate `.venv` and select the UFW parser explicitly.

```sh
python -m logbridge parse datasets/samples/ufw.log --parser ufw
```

The CLI reads UTF-8 files one line at a time. It writes a JSON Lines event for each usable record and preserves the original text, including any line ending, in `raw_log`. Validation warnings appear in the event. For unusable records, stderr reports the input path and line number, and processing continues. Exit status `0` means every record was processed, `1` indicates an input or record failure, and `2` indicates invalid command usage.

The [synthetic datasets](datasets/samples/README.md) include successful, incomplete, and malformed records. Parsing `ufw-malformed.log` demonstrates both stderr errors and an event with recoverable field errors.

### Event fields and parser coverage

- The event model records the event ID, category, type, source type, parser ID and version, and UTC processing time. Its source-independent fields are designed to support a future OCSF mapping.
- The UFW parser maps `BLOCK` and `ALLOW` to `action`, with `outcome` left `null` because the record gives a logged firewall action without an independent outcome. It maps IPv4 and IPv6 addresses, TCP, UDP, ICMP and ICMPv6, ports, and `IN` and `OUT` interfaces. [UFW logging rules](https://sources.debian.org/src/ufw/0.35-4/tests/good/logging/result) · [Linux Netfilter log format](https://github.com/torvalds/linux/blob/master/net/netfilter/nf_log_syslog.c)
- Missing or invalid normalized fields are `null`. `unmapped_fields` stores original values in lists so repeated fields survive. A bare flag contributes `null` to its list, while an explicit empty value contributes `""`. Malformed tokens and embedded packet text are kept in `unmapped_tokens`.
- Offset-bearing ISO timestamps normalize to UTC. A legacy syslog timestamp, an ISO timestamp without an offset, or a kernel uptime timestamp is kept as `original_timestamp` with a warning and a `null` normalized timestamp. RFC 3339 `-00:00` gives a known UTC instant and adds a warning about the unknown local offset. [RFC 3164 timestamp format](https://www.rfc-editor.org/rfc/rfc3164#section-4.1.2) · [RFC 3339 unknown local offset](https://www.rfc-editor.org/rfc/rfc3339.html#section-4.3)

The parser accepts text records with a `BLOCK` or `ALLOW` marker. Other UFW verdicts and structured journal exports are outside its current scope. Timestamp recognition is limited to the supported text prefixes, and normalized timestamps have microsecond precision. Each event records the revision of the parser that produced it.

## Parse an OpenSSH authentication log

```sh
python -m logbridge parse datasets/samples/ssh.log --parser ssh
```

The SSH parser matches the `sshd:` or `sshd[PID]:` program tag and `Accepted` or `Failed` SSH2 attempts for `password` and `publickey`. It accepts bare program tags and tags following a traditional syslog or ISO timestamp. An optional trailing public-key description is preserved in `unmapped_fields.public_key_description`. Standalone `Invalid user` notices and unrelated records produce stderr diagnostics without emitting an event. [OpenSSH authentication log format](https://github.com/openssh/openssh-portable/blob/master/auth.c)

Events include `username`, `auth_method`, `outcome` (`success` or `failure`), and the client IP and port. The `invalid_user` field is `true` when the attempt explicitly marks the user as invalid. `destination_port` is `null` for these forms because the server port is absent. Malformed client addresses and ports remain in `unmapped_fields` and generate validation warnings. Timestamp handling and file exit statuses follow the same rules as UFW.

## Parse an Nginx access log

```sh
python -m logbridge parse datasets/samples/nginx.log --parser nginx
```

The Nginx parser reads one record per line in the predefined `combined` format. It maps the client address, HTTP method, request target, HTTP version, status, response body bytes, referer, and user agent. The logged remote user maps to `username` when present. The request target retains its query string and percent encoding, and escaped text inside quoted values is preserved as logged. [Nginx log format and escaping](https://nginx.org/en/docs/http/ngx_http_log_module.html#log_format)

The parser retains the original timestamp and converts it to UTC when its offset is available. A dash indicates a missing value. For a request logged as `"-"`, the method, target, and version are absent. Ports and authentication outcome are unset. Invalid field values produce validation warnings, and incomplete records such as a truncated quoted field produce a line-numbered stderr diagnostic.

## Detect formats in a mixed log file

```sh
python -m logbridge parse datasets/samples/mixed.log --parser auto
```

Auto mode checks the structure of each line independently and passes the original record to the sole matching parser. An unrecognized or ambiguous format, or a failure from the selected parser, produces a line-numbered diagnostic on stderr. Ambiguous diagnostics list the matching parser names. Processing continues with the next record, and stdout contains only JSON Lines events in input order.

The synthetic mixed sample emits UFW, SSH, Nginx, and UFW events, reports an unrecognized format on line 2, and exits with status `1`. Choose `--parser auto` to detect formats or select a specific parser for the whole file.

## Save and retrieve events

```sh
logbridge parse datasets/samples/mixed.log --parser auto --db events.sqlite3
logbridge get EVENT_ID --db events.sqlite3
```

Replace `EVENT_ID` with an `event_id` from the first command's JSON Lines output. With `--db`, LogBridge commits each event to SQLite before printing the same JSON. The mixed fixture still exits `1` for line 2, and all four valid events are available to `get`.

Storage is optional. A write error stops parsing and leaves previously committed events available. Lookups open the database read-only and return exit status `1` for a missing database or event ID. The database contains the original log text, so keep it with your local log data.

## Verify a saved event

```sh
logbridge verify EVENT_ID --db events.sqlite3
```

`verify` compares the saved JSON's exact UTF-8 bytes, including `raw_log`, with the SHA-256 digest recorded at ingestion. The newline added to the JSON Lines output is outside the digest. A match exits `0`. A mismatch, missing event or database, or absent digest reports a diagnostic and exits `1`.

`get` and `verify` open the database read-only. Legacy events remain retrievable and report “no recorded digest” when verified. The schema is upgraded during ingestion, and only newly ingested events receive a digest.

A person who can rewrite both the saved event and its digest can produce a matching pair. Verification establishes consistency between the saved JSON and the recorded digest. Authenticating the originating device or original file requires separate evidence.

## Search saved events

```sh
logbridge search --db events.sqlite3
logbridge search --db events.sqlite3 --parser ssh --outcome failure
logbridge search --db events.sqlite3 --source-ip 192.0.2.10
logbridge search --db events.sqlite3 --http-status 403
logbridge search --db events.sqlite3 --action block --protocol tcp
logbridge search --db events.sqlite3 --destination-port 22 --limit 20 --offset 20
logbridge search --db events.sqlite3 --event-type firewall --count
logbridge search --db events.sqlite3 --since 2026-02-10T02:42:30Z --until 2026-02-10T08:15:00+05:30
```

Filters combine with AND. Use `--source-ip`, `--destination-ip`, `--source-port`, and `--destination-port` to match endpoints. `--protocol` matches the saved network protocol and accepts lowercase or uppercase input.

Search returns the original stored JSON as JSON Lines, newest normalized event time first, with event ID in ascending order for ties. Without time bounds, events with unknown timestamps appear last. `--since` and `--until` are inclusive, require an explicit time zone, and exclude events without a known normalized timestamp.

The default page contains up to 100 matches. Use `--limit` to set the page size and `--offset` to skip matches. `--count` prints the total as a single integer regardless of pagination. Search opens current and legacy databases read-only and uses SQLite's JSON functions to filter saved events.

## Run the local dashboard and API

Install the optional API dependencies in the development environment, then choose the event database at startup.

```sh
make venv
source .venv/bin/activate
python -m pip install '.[api]'
logbridge parse datasets/samples/mixed.log --parser auto --db events.sqlite3
logbridge serve --db events.sqlite3
```

The sample parse saves four events and exits `1` for its unrecognized line. Run the serve command separately after parsing. `make serve` uses `events.sqlite3` and port 8000 by default. Set `DB` or `PORT` to choose a different database or port.

Open [LogBridge](http://127.0.0.1:8000/) in your browser. The dashboard loads its HTML, CSS, and JavaScript from the same server as the API and works offline. In Events, use filters and pagination to narrow results. Open a row to view the raw and normalized record, copy field data, or verify its digest. Filters and pagination are stored in the URL for browser navigation.

The server listens on `127.0.0.1`, accepts `localhost` and `127.0.0.1` Host headers, and supplies no cross-origin access headers. The database path is fixed at startup. Query routes use read-only connections and return HTTP 503 if the configured database is unavailable. The health route reports the running application and version. The loopback server is intended for a trusted local workstation. Access from local processes relies on operating-system access controls.

```sh
curl 'http://127.0.0.1:8000/api/v1/health'
curl 'http://127.0.0.1:8000/api/v1/stats'
curl 'http://127.0.0.1:8000/api/v1/events?parser=ssh&outcome=failure&limit=10'
curl 'http://127.0.0.1:8000/api/v1/events/EVENT_ID/verify'
```

Swagger UI 5.36.0 and the dashboard load all assets from the local server. The Swagger page reads the local OpenAPI document and executes requests against the same server. `/redoc` redirects to `/docs`. The packaged Swagger UI directory includes the upstream license and third-party notices. [Swagger UI](http://127.0.0.1:8000/docs) · [OpenAPI specification](http://127.0.0.1:8000/openapi.json) · [Vendored asset details](src/logbridge/swagger_ui/VENDOR.md)

Event search uses the CLI filters with underscore-separated names and also accepts `category`, `has_warnings`, and `import_id`. It caps each page at 100 records and returns the total number of matches. Verification reports `verified`, `mismatch`, or `missing_digest` for an existing event. API errors include a code and message.

### Import a log file from the browser

Start LogBridge with `logbridge serve --db events.sqlite3`. Open **Import** in the sidebar and drop or choose `datasets/samples/mixed.log`. Leave the parser on **Automatic detection** and select **Preview file**. The synthetic sample shows five input records, four valid events, and a diagnostic for line 2. The warning count is the sum of validation warnings across valid events.

Review the normalized sample and diagnostics, then check the confirmation box and select **Import events**. **View imported events** opens Events filtered to that batch. The inspector lists the original filename and line number, file SHA-256, import timestamp, selected parser mode, and batch counts. Commit creates the configured SQLite database if the path is still missing. Preview leaves the database unchanged.

LogBridge stores exactly the prepared event payloads and their SHA-256 digests in one transaction with the provenance. The provenance is stored separately from event JSON, so CLI retrieval and digest verification keep their existing behavior. Identical uploaded bytes match a previous browser import regardless of filename or parser selection. Intentional reimport requires a separate confirmation. Logs ingested through the CLI lack a file-level digest for duplicate detection.

Uploads use uncompressed UTF-8 text with one record per LF or CRLF line. LogBridge rejects invalid UTF-8 and binary control characters, and displays uploaded text without interpreting it as HTML. The body limit is 10 MiB by default. Set `LOGBRIDGE_UPLOAD_LIMIT_BYTES` to a smaller positive byte count at startup to reduce it. The body has 30 seconds to arrive. Files may contain up to 10,000 records, and lines over 64 KiB are rejected individually. Preview returns up to 20 events within a 512 KiB sample budget and up to 100 diagnostics. Each server process allows two simultaneous uploads and holds up to eight previews with a combined serialized payload budget of 32 MiB. Previews expire after ten minutes and are lost on server restart.

The browser uses `GET /api/v1/imports/csrf`, then `POST /api/v1/imports/preview?parser=auto` with the raw file body, `Content-Type: application/octet-stream`, and a percent-encoded original filename in `X-LogBridge-Filename`. Commit uses `POST /api/v1/imports/{import_id}/commit` with JSON `{"allow_duplicate": false}`. Set that flag to `true` only after confirming reimport. `DELETE /api/v1/imports/{import_id}` discards a preview. Mutating requests require an exact same-origin `Origin` and the token in `X-LogBridge-CSRF`.

To include the API tests, install `python -m pip install -e '.[dev,api,api-test]'` and run `make test`.

The optional browser check uses Chromium, matching ChromeDriver, and Python Selenium. It starts loopback servers, creates disposable synthetic databases, blocks external browser requests, exercises Swagger UI and the dashboard, and saves screenshots.

```sh
python tests/browser_dashboard.py --screenshots /tmp/logbridge-screenshots
```

## Repository layout

- `src/logbridge/event.py` defines the event model and JSON representation.
- `src/logbridge/parsers/` contains the parser interface and UFW, OpenSSH, and Nginx implementations. `src/logbridge/normalization.py` provides shared field conversions.
- `src/logbridge/cli.py` streams input files and writes JSON Lines.
- `src/logbridge/storage.py` stores and retrieves serialized events in SQLite.
- `src/logbridge/search.py` provides reusable read-only event filters and pagination.
- `src/logbridge/api.py` exposes the optional local HTTP API.
- `src/logbridge/import_api.py` validates import requests and streams bounded upload bodies.
- `src/logbridge/imports.py` manages previews and saves imported events and provenance atomically.
- `src/logbridge/dashboard.html` and `src/logbridge/dashboard/` provide the dashboard and local assets.
- `src/logbridge/swagger_ui/` packages the offline documentation and its third-party notices.
- `src/logbridge/statistics.py` aggregates stored events for the API.
- `datasets/samples/` contains synthetic UFW, OpenSSH, and Nginx logs.
- `tests/` contains automated tests.
- `pyproject.toml` holds packaging metadata, development dependencies, and tool configuration.
- `AGENTS.md` describes development standards and the intended architecture.

Use synthetic test data and keep sensitive logs, JSON Lines output containing raw logs, and credentials out of Git.
