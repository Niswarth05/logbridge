# LogBridge

LogBridge is a Universal Log Pre-processing Framework inspired by Smart India Hackathon problem statement SIH26156. Its long-term goal is offline, vendor-agnostic security log normalization with adaptive parser generation, semantic integrity verification, and forensic traceability.

Version 0.3.0 adds an investigation dashboard, a local HTTP API with offline Swagger UI, and browser-based file import with provenance. The CLI supports offline UFW, OpenSSH, and Nginx parsing, optional SQLite storage, SHA-256 verification, and read-only search. [Changelog](CHANGELOG.md)

Version 0.4.0 adds live UDP and TCP Syslog collection, collector sessions, observed-source monitoring, and transport provenance. [Changelog](CHANGELOG.md)

**Local security** — Use a private workstation and an owner-only database directory. Local clients share operator privileges. Read the [deployment and backup guide](SECURITY.md), [threat model](docs/security/threat-model.md) and [security review](docs/security/security-review.md) before handling sensitive logs.

Version 0.5.0.dev0 adds execution of locally approved declarative parser definitions, opt-in [unknown record retention](#retain-and-inspect-unknown-records), [offline structural analysis](#analyze-an-unknown-group), [candidate field mappings](#review-candidate-field-mappings), [native CSV, TSV and pipe columns](#review-native-columns) and an interactive [Parser Studio](#explore-unknown-groups-in-parser-studio) with in-memory mapping drafts, [declarative parser generation](#generate-and-test-a-parser), [approval](#approve-and-inspect-a-parser-version), [activation and rollback](#activate-switch-and-roll-back-a-parser), and [historical reprocessing](#reprocess-retained-samples).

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

## Evaluate real-world formats

The [Stage 7A report](docs/evaluation/real-world-evaluation.md) documents the sources, research-use terms, held-out methodology, results and limitations. Review the terms before acquisition. The first command downloads the pinned public files to an ignored directory. Subsequent evaluations run offline. Use separate report names to preserve the original Stage 7A output.

```sh
.venv/bin/python -m benchmarks.real.acquire dist/real-data
make benchmark-real REAL_REPORT=dist/stage7a1-baseline.json
.venv/bin/python -m benchmarks.real.native --data dist/real-data --output dist/stage7a1-native.json
```

Set `REAL_DATA` and `REAL_REPORT` to use other local paths. Normal unit tests require no external data. The [Stage 7A.1 comparison](docs/evaluation/native-columns.md) reports the original unassisted results alongside native parsing with confirmed headers. It separates prior regression rows from additional UCI observations. The [Stage 7A.2 comparison](docs/evaluation/structural-groups.md) measures grouping, diversity, evictions and cost under identical storage limits. The [Stage 7A.3 evaluation](docs/evaluation/semantic-mapping.md) separates automatic, header-assisted and manual field assignments.

## Measure local performance

Run the Linux benchmark harness from the checkout with the editable installation. The query comparison needs the optional API test dependencies. The live section sends synthetic traffic only to IPv4 loopback. Each invocation creates a new report directory under ignored `dist/` and uses disposable databases on that filesystem.

```sh
.venv/bin/python -m pip install -e '.[dev,api,api-test]'
make benchmark-performance-quick
make benchmark-performance
make benchmark-performance PERF_ARGS='--sections parse registry --counts 1000 10000 --seed 73 --repetitions 3'
```

The full run also profiles the verified Stage 7A development corpus if it is available locally. It never downloads data. See the [Stage 7B.1 baseline](docs/evaluation/performance.md) for limits, measured results, skipped cases and comparison instructions. The [Stage 7B.2 comparison](docs/evaluation/performance-optimization.md) includes the separate batch, WAL, burst and post-commit latency experiments. Performance runs are separate from `make test`, which checks the harness with small fixtures and no speed thresholds.

## Parse a UFW log file

Activate `.venv` and select the UFW parser explicitly.

```sh
python -m logbridge parse datasets/samples/ufw.log --parser ufw
```

The CLI reads UTF-8 files one line at a time. All file parsers enforce 64 KiB per record including the line ending. The CLI drains an oversized line, reports it once and continues. It writes a JSON Lines event for each usable record and preserves the original text, including any line ending, in `raw_log`. Validation warnings appear in the event. For unusable records, stderr reports the input path and line number, and processing continues. Exit status `0` means every record was processed, `1` indicates an input or record failure, and `2` indicates invalid command usage.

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

The SSH parser matches the exact `sshd` and `sshd-session` program tags, with an optional PID, followed by an `Accepted` or `Failed` SSH2 attempt for `password` or `publickey`. It accepts bare program tags and tags following a traditional syslog or ISO timestamp. An optional trailing public-key description is preserved in `unmapped_fields.public_key_description`. Standalone `Invalid user` notices, session notices, and unrelated records produce stderr diagnostics without emitting an event. [OpenSSH authentication log format](https://github.com/openssh/openssh-portable/blob/master/auth.c)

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

## Use custom parser definitions

Review definitions and test representative records before enabling a parser directory. A definition declares literal detection conditions, delimiter or key-value extraction, and typed mappings into the existing event model. [Definition format and limits](docs/parser-definitions.md)

```sh
definitions=datasets/samples/declarative/definitions
logbridge parser validate "$definitions/lab-firewall.json"
logbridge parser test "$definitions/lab-firewall.json" datasets/samples/declarative/firewall.txt
logbridge parser list --parser-dir "$definitions"
logbridge parse datasets/samples/declarative/gateway.txt --parser lab-gateway --parser-dir "$definitions"
logbridge parse datasets/samples/declarative/auth.txt --parser auto --parser-dir "$definitions" --db events.sqlite3
logbridge search --db events.sqlite3 --parser lab-auth
```

Validation prints the parser ID and revision. Testing prints ordinary event JSON Lines and sends record errors to stderr. It has no database option. Listing prints the installed built-ins and any definitions loaded from the supplied directory. Definition and selection errors exit with status 2, and record failures exit with status 1.

The collectors accept the same explicit directory. Choose a custom ID or use `auto` to check built-in and approved custom parsers together. [UDP and TCP collection](#collect-udp-syslog)

```sh
logbridge collect --transport tcp --parser auto --parser-dir "$definitions" --db events.sqlite3
```

The synthetic examples cover a delimited firewall verdict, key-value gateway activity, and delimited authentication. The firewall definition maps `DENY` to `block`. The gateway's `peer` address stays unmapped because its role is unspecified. The authentication example preserves an offset-less timestamp and reports the ambiguity. Stored custom events use the same search and digest verification as built-in events.

## Retain and inspect unknown records

Use `--retain-unknown` with automatic detection and SQLite to investigate unfamiliar formats. The option is off by default. Only bounded, single-record UTF-8 text with no matching parser is eligible. Ambiguous matches, recognized malformed records, invalid frames, invalid text and oversized records stay out of discovery storage.

Try the synthetic firewall sample twice before enabling its definition. Run these commands in an interactive shell. Each of the first two parses reports `unrecognized format` on line 1, emits no event and exits `1`.

```sh
db=$(mktemp -d)/discovery.sqlite3
fixture=datasets/samples/declarative/firewall.txt
logbridge parse "$fixture" --parser auto --db "$db" --retain-unknown
logbridge parse "$fixture" --parser auto --db "$db" --retain-unknown
logbridge unknown list --db "$db" --limit 10
group_id=$(logbridge unknown list --db "$db" | python -c 'import json,sys; print(json.load(sys.stdin)["groups"][0]["group_id"])')
logbridge unknown show "$group_id" --db "$db" --limit 1 --offset 0
```

The list shows one group with two occurrences and two retained samples. It omits raw records. **Show reveals the saved text and provenance**, which may contain sensitive data. Both commands are read-only and return a single JSON object. Use `--limit` (1–100, default 100) and `--offset` (default 0) to page through groups or samples.

Now enable the approved definition and parse the same file again. The new event is searchable and verifiable. Both previous samples remain unchanged.

```sh
logbridge parse "$fixture" --parser auto --parser-dir datasets/samples/declarative/definitions --db "$db" --retain-unknown
logbridge search --db "$db" --parser lab-firewall --action block
event_id=$(logbridge search --db "$db" --parser lab-firewall | python -c 'import json,sys; print(json.load(sys.stdin)["event_id"])')
logbridge verify "$event_id" --db "$db"
logbridge unknown list --db "$db"
```

Collectors can share the same unknown groups. Run each command in a separate terminal with the same database path.

```sh
logbridge collect --transport udp --parser auto --db events.sqlite3 --retain-unknown
logbridge collect --transport tcp --parser auto --db events.sqlite3 --retain-unknown
```

Retained messages still count as rejected. The default policy keeps the 128 most recently observed groups and five newest samples per group. Set `--unknown-max-groups` (1–256) and `--unknown-samples-per-group` (1–16) on each writer to change these limits. The list's `retention` object accounts for evicted groups and samples. Collectors keep their 8 KiB default payload limit.

Groups describe structure only. Browser imports, event search and event statistics continue to operate on normalized events. Parser Studio reads retained evidence separately. See [fingerprint rules, storage guarantees and limitations](docs/unknown-records.md) and the [synthetic grouping fixture](datasets/samples/unknown.txt).

### Compare structural variants

Use `--unknown-retention representative` on each opted-in file or collector writer to favor distinct structures and bodies within the same limits. The default remains `latest`. This synthetic file has seven intentional rejections. Use a new temporary database to isolate the example.

```sh
db="$(mktemp -d)/variants.sqlite3"
logbridge parse datasets/samples/structural-variants.txt --parser auto --db "$db" \
  --retain-unknown --unknown-retention representative || test "$?" -eq 1
group_id=$(logbridge unknown list --db "$db" | python -c 'import json,sys; print(max(json.load(sys.stdin)["groups"],key=lambda g:g["occurrences"])["group_id"])')
logbridge unknown analyze "$group_id" --variants --json --db "$db"
logbridge serve --db "$db"
```

Open **Parser Studio → the group with three observations → Structure**. Two distinct bodies and a duplicate belong to this group. Across related fingerprints, `note` occurs in two of four distinct bodies, once empty and twice missing. Compare the field order in the expanded variant table. Either authentication group shows conflicting types for `port`. These comparisons leave stored IDs, mappings and parser rules unchanged. [Rules and limits](docs/unknown-records.md#structural-comparison-v1)

## Analyze an unknown group

Run `logbridge unknown analyze GROUP_ID --db events.sqlite3 --json` with an ID from `unknown list`. The command reads the retained samples for that group in one snapshot. Omit `--json` for indented output.

Try the synthetic observations in a fresh temporary database. The parse step reports four unrecognized lines and exits 1 as expected.

```sh
db=$(mktemp -d)/analysis.sqlite3
logbridge parse datasets/samples/unknown.txt --parser auto --db "$db" --retain-unknown
logbridge unknown list --db "$db"
group_id=v1-70ce7a9b0ea573703a74958ab519b72c2840c68842f437c050acc53ab054d78c
logbridge unknown analyze "$group_id" --db "$db" --json
```

The first two records support a space-separated `key_value` layout. Both start with `SYN-OBS`. The `peer` position contains one IPv4 and one IPv6 address. Its network role stays unknown. The repeated firewall example above has only one distinct body and returns `insufficient_evidence`.

The report excludes complete records and provenance. **Key names and short stable literals can still contain sensitive data.** A null `layout` and warnings explain inconclusive results. [Evidence rules and limits](docs/unknown-records.md#analyze-one-group)

## Review candidate field mappings

Use a group ID from `unknown list`. Both commands read one group without changing the database.

```sh
logbridge unknown suggest "$group_id" --db "$db"
logbridge unknown suggest "$group_id" --db "$db" --json
```

Stage 4B extends address suggestions to source and destination ports, network protocol, firewall action, authentication outcome, HTTP status and original timestamp. Each suggestion requires an explicit label and compatible values across all distinct bodies in an inferred key-value layout. Two distinct bodies are the minimum. Duplicate records add no support. Generic labels such as `peer`, `PORT` and `STATUS` stay unresolved. Competing compatible aliases are withheld. Zero suggestions is a successful review.

The version 2 result includes original keys, aggregate counts and reasons. It omits observed values. A valid time without an offset can support `original_timestamp`. Only a group where every time identifies an instant qualifies for `normalized_timestamp`. Review creates no events or parser definitions.

### Review aliases and optional fields

**Suggested mappings** preserves each original key and explains the matched alias. Supported examples include `srcaddr`, `destinationAddress`, `source.port`, `network.transport` and `http.response.status_code`. Values must pass the target validator. A generic `IP`, `PORT`, `STATUS` or `RESULT` still needs manual review.

For fields that vary across related key-value fingerprints, inspect **Optional fields across variants** or the `families[].optional_mappings` array from `unknown analyze GROUP_ID --variants --db PATH --json`. Compare present, missing, empty and compatible counts. These rows are excluded from bulk acceptance. A family alone cannot authorize a parser. See [optional evidence](docs/candidate-mapping.md#optional-evidence).

For native Zeek connections, supply the actual tab-separated `#path`, `#fields` and `#types` declarations in **Columns**. Review the endpoint roles and separately confirm Unix seconds before using `ts`. Other supported explicit unit labels include `unix_seconds` and `timestamp_ms`. Numeric size alone never establishes a time or unit. [Timestamp conversions](docs/parser-definitions.md#unix-time)

Try [the synthetic discovery file](datasets/samples/advanced-discovery.txt) in a fresh database. Expect 11 unrecognized lines, exit 1 from ingestion and four groups. The loop inspects all four.

```sh
db=$(mktemp -d)/mapping.sqlite3
logbridge parse datasets/samples/advanced-discovery.txt --parser auto --db "$db" --retain-unknown || test "$?" -eq 1
logbridge unknown list --db "$db" | python -c 'import json,sys; print(*(g["group_id"] for g in json.load(sys.stdin)["groups"]), sep="\n")' |
while read -r group_id
do
  logbridge unknown analyze "$group_id" --db "$db" --json
  logbridge unknown suggest "$group_id" --db "$db" --json
done
```

See [accepted labels, value checks, conflict rules and JSON versions](docs/candidate-mapping.md).

## Save and retrieve events

```sh
logbridge parse datasets/samples/mixed.log --parser auto --db events.sqlite3
logbridge get EVENT_ID --db events.sqlite3
```

Replace `EVENT_ID` with an `event_id` from the first command's JSON Lines output. With `--db`, LogBridge commits each event to SQLite before printing the same JSON. The mixed fixture still exits `1` for line 2, and all four valid events are available to `get`.

The file command defaults to one transaction per event. For regular files, opt in to bounded batches with `--db`. For example, run `logbridge parse datasets/samples/nginx.log --parser auto --db events.sqlite3 --batch-size 25 --flush-ms 10`. Each batch commits before its first JSON line is printed. Rows stay in input order. A failed batch produces no success output. A crash after commit can leave rows in the database that never reached stdout. Check the database before retrying a file.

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

The default page contains up to 100 matches. Use `--limit` to set the page size and `--offset` to skip matches. `--count` prints the total as a single integer regardless of pagination. Search opens current and legacy databases read-only. The first event writer builds a separate search table and indexes in one transaction. Plan for extra storage and a write lock during this one-time backfill. Reads use the original JSON when the search table is absent or incomplete. Neither path reserializes saved events.

## Collect UDP Syslog

Start the collector in one terminal. It binds to `127.0.0.1:1514` by default and writes to the specified SQLite database.

```sh
logbridge collect --transport udp --host 127.0.0.1 --port 1514 --parser auto --db events.sqlite3
```

`make collect` uses the same defaults. Override `DB`, `SYSLOG_HOST`, `SYSLOG_PORT`, or `COLLECT_PARSER` as needed. The listen address can be an IPv4 or IPv6 literal, and port `0` requests an available port from the OS. Use `auto`, `ufw`, `ssh`, or `nginx` as the parser. The collector accepts one parser-compatible UTF-8 record per datagram, including conventional priority-prefixed BSD Syslog records. General RFC 5424 envelope and structured-data parsing is outside this stage.

In a second terminal, send a synthetic SSH attempt with util-linux `logger` and inspect the database.

```sh
logger --udp --server 127.0.0.1 --port 1514 --rfc3164 --tag sshd \
  'Failed password for demo from 192.0.2.10 port 51234 ssh2'
logbridge search --db events.sqlite3 --parser ssh
```

Press **Ctrl+C** or send `SIGTERM` to stop receiving and finish work already in the application's queue. The collector reports `received`, `accepted`, `rejected`, and `dropped` on stderr. The defaults are 8 KiB per datagram and 256 pending datagrams. Oversized, malformed, unsupported, and invalid UTF-8 messages count as rejected. A full queue drops the arriving datagram. A database write failure stops the collector with a nonzero status. The failed batch and remaining queued datagrams count as dropped.

For each accepted event, the collector saves its original datagram bytes as a BLOB in `udp_event_provenance`, linked by event ID. The row records the observed sender IP and port, the local UTC reception time, and the transport. The normalized event's network endpoints and timestamp come from the log text, and `raw_log` retains the full decoded datagram including its priority prefix and line ending. Use `logbridge.collector_storage.load_udp_provenance` for read-only access in Python. The existing event digest covers event JSON. The separate transport row is outside that digest.

UDP can lose, duplicate, or reorder messages. The counters cover datagrams read by the application and exclude network and kernel losses. Plaintext UDP lacks encryption, delivery acknowledgments, and sender authentication. The observed sender may be a relay, and source addresses can be inaccurate or spoofed. Keep the default loopback binding for local collection and use a trusted network if you opt into a non-loopback address. [UDP Syslog reliability and security considerations](https://www.rfc-editor.org/rfc/rfc5426.html#section-4)

## Collect TCP Syslog

TCP uses the same default address, port, and parser selection as UDP.

```sh
logbridge collect --transport tcp --host 127.0.0.1 --port 1514 --parser auto --db events.sqlite3
# Equivalent Makefile target
make collect SYSLOG_TRANSPORT=tcp
```

Send a synthetic octet-counted SSH message with util-linux `logger`.

```sh
logger --tcp --server 127.0.0.1 --port 1514 --rfc3164 --octet-count --tag sshd \
  'Failed password for demo from 192.0.2.10 port 51234 ssh2'
logbridge search --db events.sqlite3 --parser ssh
```

TCP detects framing at each message boundary. ASCII decimal digits followed by a space give the byte length for an RFC 6587 octet-counted message. Other messages end with LF or CRLF. The original payload excludes the count prefix or line delimiter. An octet-counted payload can include a trailing newline as part of its counted bytes. As with UDP, payloads must contain one supported UTF-8 log record. [RFC 6587 framing](https://www.rfc-editor.org/rfc/rfc6587.html#section-3.4)

The TCP listener allows 16 active connections by default. Each client has its own bounded framing buffer and a 30-second idle timeout. The maximum payload is 8 KiB and the writer queue holds 256 messages. A full queue pauses reads and applies TCP backpressure. An oversized or malformed frame closes the affected connection. A complete frame with invalid UTF-8 or an unrecognized message is rejected, and the connection can continue. A partial frame at connection close or idle timeout is rejected. Ctrl+C or `SIGTERM` stops new reads and drains complete messages already read into the application. A database failure stops collection with a nonzero exit status.

The TCP collector stores message bytes and the observed peer IP, peer port, local UTC reception time, and transport in `tcp_event_provenance`. The event JSON and its digest are committed in the same transaction. Use `logbridge.collector_storage.load_tcp_provenance` for read-only access in Python. The UDP provenance table and historical event payloads retain their existing schema and contents.

TCP delivery acknowledges bytes at the transport layer. It cannot confirm that LogBridge parsed or committed a message. Plaintext TCP provides neither sender authentication nor encryption, and the observed peer may be a relay. Keep the loopback default for local collection. [RFC 6587 message transfer](https://www.rfc-editor.org/rfc/rfc6587.html#section-3) · [Security considerations](https://www.rfc-editor.org/rfc/rfc6587.html#section-5)

### Collection persistence

Both transports default to `--batch-size 25 --flush-ms 10`. Use `--batch-size 1` to commit each event separately. The limits are 1–100 events and 1–1,000 ms. The timer starts with the first staged event. It bounds intentional waiting. Parsing, queueing, lock contention and disk writes can add latency. File ingestion checks the timer between records and flushes before diagnostics and at EOF.

A collector counts a message as accepted after SQLite commits its event JSON, SHA-256, search fields, original bytes, transport provenance, session link and acceptance checkpoint together. A failed transaction rolls back the batch and stops collection with a nonzero status. Earlier commits remain available. Ctrl+C and SIGTERM drain complete messages already read. A crash can lose queued and staged work. Neither transport acknowledges persistence.

The CLI summary and collection APIs expose `pending = received - accepted - rejected - dropped`. The existing `dropped` total includes `queue_dropped` (UDP queue full), `failed_persistence` (failed event batch) and unattempted work abandoned on fatal errors. Do not add these subsets to the total. Older sessions lack this breakdown and show zero for the new subsets.

Collectors add provenance and session tables as needed. Existing event JSON and recorded digests stay byte-for-byte intact, and historical events with no recorded digest retain that status.

## Monitor live collection

Point the collectors and dashboard at the same SQLite file. UDP and TCP can listen on the same numbered port. Run each command in its own terminal.

```sh
logbridge collect --transport udp --db events.sqlite3
logbridge collect --transport tcp --db events.sqlite3
logbridge serve --db events.sqlite3
```

Open **Sources** in the dashboard. The page refreshes every three seconds and can be paused. It shows collector sessions and counters, accepted events per UTC minute, and recent diagnostic counts. A source is an observed peer IP and transport pair derived from accepted events. Select a source or session to see its events, and use **Edit label** to give a source a descriptive name. Active TCP connections are a separate count. UDP sends individual datagrams, and an observed IP may belong to a relay or be spoofed. Source labels and observed addresses provide no authentication.

Collectors record a heartbeat about once a second. A saved running session becomes **Stale** after 15 seconds without a heartbeat. A graceful exit records **Stopped**. **Failed** requires a recorded failure. If SQLite is unavailable at termination, stderr reports the failure and the session can age into **Stale**, with its termination time unknown. Heartbeats and shutdown refresh the counters between event checkpoints. A stale session shows only its last saved observations. The database keeps the latest 500 diagnostic entries with codes and counts, without raw log content.

The event inspector shows the observed peer address and port, transport, reception time, session ID, and original payload size and SHA-256. Transport provenance and labels are separate from the digested event JSON. The payload SHA-256 is computed from the stored transport bytes for display. Existing collected events can appear as observed sources with an unknown collection session.

Use the following endpoints with the local API. List endpoints accept `limit` and `offset`, with a maximum page size of 100.

| Endpoint | Result |
| --- | --- |
| `GET /api/v1/sources` | Peer observations with time bounds, counts, parser distribution, and recent session IDs |
| `GET /api/v1/sources/{transport}/{observed_ip}` | One peer and a page of its collection session IDs |
| `PATCH /api/v1/sources/{transport}/{observed_ip}` | Set a descriptive label or clear it with JSON `{"label": null}` |
| `GET /api/v1/collections/sessions` | Persisted sessions and heartbeat-based status |
| `GET /api/v1/collections/stats` | Session counters, active TCP connections, and accepted-event activity |
| `GET /api/v1/collections/diagnostics` | Recent sanitized diagnostic counts |
| `GET /api/v1/events?observed_ip=127.0.0.1&transport=tcp` | Stored events from that observed peer |
| `GET /api/v1/events?collection_session=SESSION_ID` | Stored events accepted by that collector session |

The label endpoint requires the same-origin and CSRF protections used for browser import. Event queries distinguish `observed_ip` from `source_ip`, which comes from the log text. Session counters cover monitored collector runs. The source, parser, and activity views also include older events with transport provenance.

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

The server listens on `127.0.0.1`, accepts `localhost` and `127.0.0.1` Host headers, and supplies no cross-origin access headers. The database path is fixed at startup. Query routes use read-only connections and return HTTP 503 if the configured database is unavailable. The health route reports the running application and version. The loopback server is intended for a trusted local workstation. Local processes can access the API without signing in. Browser mutations require the exact local origin and a server-issued CSRF token. Responses request no caching. Hidden controls in dashboard text and terminal lookup output are escaped for display. The clipboard and redirected event JSON can still include the original data.

```sh
curl 'http://127.0.0.1:8000/api/v1/health'
curl 'http://127.0.0.1:8000/api/v1/stats'
curl 'http://127.0.0.1:8000/api/v1/events?parser=ssh&outcome=failure&limit=10'
curl 'http://127.0.0.1:8000/api/v1/events/EVENT_ID/verify'
```

Swagger UI 5.36.0 and the dashboard load all assets from the local server. The Swagger page reads the local OpenAPI document and executes requests against the same server. `/redoc` redirects to `/docs`. The packaged Swagger UI directory includes the upstream license and third-party notices. [Swagger UI](http://127.0.0.1:8000/docs) · [OpenAPI specification](http://127.0.0.1:8000/openapi.json) · [Vendored asset details](src/logbridge/swagger_ui/VENDOR.md)

Event search uses the CLI filters with underscore-separated names and also accepts `category`, `has_warnings`, and `import_id`. It caps each page at 100 records and returns the total number of matches. Verification reports `verified`, `mismatch`, or `missing_digest` for an existing event. API errors include a code and message.

### Explore unknown groups in Parser Studio

With the optional API dependencies installed, run this example in a fresh temporary database. The fixture deliberately matches no built-in parser. Expect eleven line diagnostics and exit 1 from ingestion.

```sh
db=$(mktemp -d)/studio.sqlite3
logbridge parse datasets/samples/advanced-discovery.txt --parser auto --retain-unknown --db "$db" || test "$?" -eq 1
logbridge serve --db "$db"
```

Open [Parser Studio](http://127.0.0.1:8000/#studio) from the sidebar. The example contains four groups, eleven retained samples and zero evictions. Search by all or part of a group ID. Select the ID to inspect its **Overview**, **Samples**, **Structure**, **Columns** and **Suggested mappings**. Use **Refresh** to take a new snapshot after collection or eviction.

The firewall, web and authentication groups support six, three and three suggestions respectively. The fourth group leaves three fields unresolved. Each decision draws on two distinct bodies. The web times qualify for UTC normalization, while one authentication time lacks an offset.

Use **Reveal samples** only when you need the original text and provenance. Switching sections or selecting **Hide samples** clears the displayed records. Treat field names and any screenshots as sensitive. [Discovery API and privacy](docs/unknown-records.md#parser-studio-and-the-discovery-api)

#### Edit and validate field mappings

In **Suggested mappings**, select **Edit mappings** for a group with an inferred layout. The editor starts with every target blank. Use **Accept** or **Reject** on a suggestion, pick another target, or select **Leave unmapped**. **Accept all compatible** fills only untouched suggestions whose targets are free. **Reset** clears a row for review. **Reset all** clears the draft.

Try these checks with the fixture above.

- In the six-field firewall group, accept all suggestions. Assign both `SRC` and `DST` to `source_ip`. Both rows are blocked until you correct the conflict. Restore `DST` to `destination_ip`.
- In the unresolved group, choose `source_port` for `PORT` and `http_status` for `STATUS`. Those assignments are compatible with this data, but you still need independent knowledge of the format to establish their meaning. Mapping `PROTO` to `network_protocol` fails because one observation is unsupported.
- In the authentication group, accept `EVENT_TIME` as `original_timestamp`. A missing time zone raises a warning. The original timestamp remains usable.

The server checks each change after a short pause. **Validate mappings** checks immediately. If retention changes the sample set, refresh and review the new evidence. The browser asks before discarding edits. Leaving the editor discards even validated drafts. Mapping validation alone creates no definition. [Draft validation rules and API](docs/candidate-mapping.md#validating-a-draft)

#### Review native columns

Start with synthetic data rows in a fresh local database. The discovery command reports three unknown rows and exits 1.

```sh
db="$(mktemp -d)/columns.sqlite3"
logbridge parse datasets/samples/native-columns.csv --parser auto --retain-unknown --db "$db" || test "$?" -eq 1
logbridge unknown list --db "$db"
logbridge unknown analyze v1-363609d9136bae0e406218899992316c752d74592342825330f6fe3e009a6f4e --columns --json --db "$db"
logbridge serve --db "$db"
```

1. Open [Parser Studio](http://127.0.0.1:8000/#studio), select the group and choose **Columns**. Check the six comma-separated positions, IP families and three empty final cells. Keep **Explicit selection only**.
2. Enter `SRC,DST,Destination Port,Protocol,Note,Spare` in **Column names** or leave it blank to assign roles manually. Confirm the order and select **Map columns**. Review and accept the four compatible suggestions. Leave the last two columns unmapped.
3. Generate `native-csv` version `1.0.0` with a display name and reviewed event classification. Check the detection rule, generate the definition, test samples and preview an event. The note contains a decoded comma and quote. The original log keeps its escaping.
4. Approve, register and separately activate the version under **Parsers**. After stopping the server, run `logbridge parse datasets/samples/native-columns.csv --db "$db" --parser native-csv`. Use **Reprocess samples** for explicit historical review instead of reading the file again if you want retained sample links.

The [column review guide](docs/parser-generation.md#review-native-columns) also covers tab-separated Zeek metadata, automatic flow detection and the protected local API. Split headers and metadata from data rows before ingestion. Each physical line must be a complete record.

#### Generate and test a parser

After mapping validation passes, choose **Generate parser**. For the synthetic firewall group, enter `demo-firewall`, `Synthetic firewall` and `1.0.0`. Review and confirm the event classification (for example, `network`, `firewall`, `lab`) and the `SRC=` prefix with its five additional key boundaries. Choose **Generate definition**, inspect the schema v1 JSON, then **Test samples**.

Expect three parsed firewall records from two distinct bodies. **Preview event** deliberately reveals one normalized event including its raw log. **Edit configuration** lets you revise the rule. **Copy definition** and **Download JSON** export an inactive draft. Testing never writes events, registers parsers or reprocesses history. Review [detection limits, API requests and CLI export checks](docs/parser-generation.md) before using an exported definition.

#### Approve and inspect a parser version

After the firewall tests pass, select **Review and register**. Check the identity, event classification, detection literals, mappings, sample results, unrelated controls and SHA-256. Expand **Full definition and value mappings** to check every conversion. Only approve a rule you understand. Acknowledge any warnings separately. Keep secrets and sample records out of the optional notes.

Check the approval box and choose **Approve and register**. LogBridge repeats the checks and saves the exact definition, approval and history together in the selected SQLite database. A restart preserves the registration. If a review expires after 15 minutes or the server restarts before approval, test again. If the samples changed, refresh the group and review the new evidence.

In **Parsers → Registered custom parsers**, choose **Inspect** to review the history, verify integrity or download the JSON. Repeat the Studio workflow with the same ID and a new version such as `1.1.0`, then select **Compare versions**. Both versions start **inactive**. Registration alone leaves the current parser selection unchanged. File-based loading through `--parser-dir` remains explicit.

Use the same database as the Studio example with the following read-only commands. Export requires a new destination file.

```sh
logbridge registry list --db "$db"
logbridge registry show demo-firewall 1.0.0 --db "$db"
logbridge registry verify demo-firewall 1.0.0 --db "$db"
logbridge registry export demo-firewall 1.0.0 --db "$db" --output demo-firewall-1.0.0.json
logbridge parser validate demo-firewall-1.0.0.json
```

Approval records a local decision without authenticating a person. The checks cover bounded examples and cannot rule out future collisions. A database administrator can rewrite a definition, its digest and its audit history. See the [registry API, transaction guarantees and limitations](docs/registry.md).

#### Activate, switch and roll back a parser

In **Parsers**, inspect an approved version and choose **Activate**. Confirm the parser ID, versions, digest and impact. Inspect another approved version to switch, or inspect the current one to **Roll back** to its immediate predecessor. **Deactivate** removes the ID from future selection. **Activation history** lists changes by revision. The selected version survives restarts.

For a CLI demonstration, use the same database and two approved versions from the walkthrough. Give `1.1.0` a different event type such as `perimeter`. Run these commands in the same shell after stopping the dashboard or set `db` to its database path. Type `yes` at each change prompt.

```sh
sample=$(mktemp)
head -n 3 datasets/samples/advanced-discovery.txt > "$sample"
logbridge registry activate demo-firewall 1.0.0 --db "$db"
logbridge parse "$sample" --parser auto --db "$db"
logbridge registry activate demo-firewall 1.1.0 --db "$db"
logbridge parse "$sample" --parser demo-firewall --db "$db"
logbridge registry rollback demo-firewall --db "$db"
logbridge parse "$sample" --parser auto --db "$db"
logbridge registry deactivate demo-firewall --db "$db"
logbridge registry history demo-firewall --db "$db"
logbridge parse "$sample" --parser auto --retain-unknown --db "$db"
```

With no other matching parser, the last command retains three observations and exits 1. Earlier events keep their original `parser_id`, `parser_version`, `definition_sha256` and `registry_revision`. File and browser parsing pin one selection per batch. Repeat an import preview after a registry change. UDP and TCP collectors check for changes at each heartbeat, normally about once a second. **Sources** shows each session's revision and any reload failure. Failed reloads reject incoming records until recovery.

Active parsers are scoped to the selected database. CLI files without `--db` continue to use the built-ins and optional `--parser-dir` files. Duplicate IDs across sources block loading. Multiple matches in automatic mode remain ambiguous. See [confirmation, retries, collision handling and the API](docs/registry.md#activation-and-version-management).

#### Reprocess retained samples

Activation only affects future ingestion. To derive events from retained observations, open the firewall group in **Parser Studio → Reprocess samples**, select the active parser and choose **Preview retained samples**. Check the version, digest, count unavailable through eviction and individual results. **Inspect event** reveals the original log. For a subset, uncheck samples and choose **Preview selection**.

Choose **Review and save** and confirm the successful results. Use **Reprocessing history** to revisit batches and **View batch events** to search their events. The inspector shows the original observation time and the separate reprocessing time. Historical events and sample bytes stay unchanged.

For a CLI example, start with the approved, inactive versions from the walkthrough. Use the group ID containing `SPT` from Parser Studio. Substitute the printed batch and event IDs in the inspection commands.

```sh
logbridge registry activate demo-firewall 1.0.0 --db "$db"
logbridge reprocess preview GROUP_ID --parser demo-firewall --db "$db"
logbridge reprocess confirm GROUP_ID --parser demo-firewall --parser-version 1.0.0 --db "$db"
logbridge reprocess history --db "$db"
logbridge reprocess show BATCH_ID --db "$db"
logbridge search --reprocessing-batch BATCH_ID --db "$db"
logbridge verify EVENT_ID --db "$db"
```

Each CLI confirmation shows a fresh in-memory preview. Type `yes` to save it. Add `--sample-id` once per desired sample or `--show-events` to print sensitive previews. Repeating preview with the same parser definition shows the already processed samples as skipped. Switch to `1.1.0` and review again to create additional events linked to their predecessors. This requires a separate `repeat` acknowledgement. [API requests, retention limits, retries and transaction guarantees](docs/reprocessing.md)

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

## Test with real Linux services

On Kali or Debian, use a regular user with rootless user, network, mount, and PID namespaces enabled. The lab requires OpenSSH client and server, Nginx, `ip`, `unshare`, `mount`, an existing `/dev/log` socket, Chromium with matching ChromeDriver, and Python Selenium. Install LogBridge with the `api` extra in its virtual environment first.

```sh
.venv/bin/python -m pip install -e '.[api]'
/usr/bin/python3 tests/real_linux_lab.py --cli .venv/bin/logbridge
```

The lab creates a private loopback network, overlays `/dev/log` with a private capture socket inside its mount namespace, and starts disposable OpenSSH and Nginx instances with temporary keys and configs. It makes one successful and one rejected public-key login and requests HTTP 200 and 403 responses. The lab forwards native OpenSSH Syslog datagrams and Nginx combined access records to both collectors while Chromium is on the Sources page. It compares the stored events with the observed service behavior, the original bytes, and the recorded peer metadata. The lab cleans up its files and leaves host service configuration and firewall state untouched.

In a Kali run with OpenSSH 10.6p1 and Nginx 1.30.4, each transport reported **16 received, 4 accepted, 12 rejected, and 0 dropped**. All four supported records were identified on each transport and all eight digests verified. The rejected records were unsupported OpenSSH startup, connection, and session notices. The notice count can vary between runs.

- OpenSSH emitted the supported attempts under `sshd-session` with a traditional timestamp and no hostname in the local Syslog datagram. SSH parser revision `0.1.1` recognizes that exact tag. The timestamp text is retained and the normalized time remains unknown because the record supplies neither year nor offset.
- Nginx logged `\x22` and `\x5C` for quotes and backslashes in the user agent. The parser retained those escapes and the percent-encoded request target. The real 403 sent 153 body bytes in this run, while the synthetic acceptance fixture supplies zero.
- Real UFW validation remains pending. The Kali lab lacked UFW and an isolated VM runtime. Synthetic UFW tests cover the supported block and allow records. For real UFW evidence, use a disposable VM with its own kernel and UFW enabled on an isolated network. Limit traffic to a lab peer and a dedicated test port. Read the guest kernel journal in a text format such as `journalctl -k -o short-iso`, forward its observed `[UFW BLOCK]` or `[UFW ALLOW]` lines, and compare them with the stored events. By default, Netfilter kernel `LOG` output is restricted to the initial network namespace. [Linux Netfilter settings](https://docs.kernel.org/6.17/networking/netfilter-sysctl.html) · [UFW manual](https://manpages.debian.org/unstable/ufw/ufw.8.en.html)

Use one supported UTF-8 record per message. Journal JSON, untagged SSH diagnostic output, and custom Nginx access formats require a compatible text export or parser. The lab uses temporary service logs generated by its own requests. Keep host logs and credentials out of the test fixtures.

## Repository layout

- `src/logbridge/event.py` defines the event model and JSON representation.
- `src/logbridge/parsers/` contains the parser interface and UFW, OpenSSH, and Nginx implementations. `src/logbridge/normalization.py` provides shared field conversions.
- `src/logbridge/parsers/definition.py` validates declarative parser definitions. `declarative.py` executes them through the shared parser interface.
- `src/logbridge/cli.py` provides commands for file parsing, live collection, storage queries, and the local server.
- `src/logbridge/collector.py` receives UDP datagrams and provides a shared parser and SQLite writer for live collection.
- `src/logbridge/tcp_collector.py` manages TCP connections and backpressure. `src/logbridge/tcp_framing.py` handles octet-counted and line-delimited frames.
- `src/logbridge/collector_storage.py` saves message bytes and receiver observations alongside digested events in SQLite.
- `src/logbridge/collection_monitor.py` saves session heartbeats, counters, and bounded diagnostics. `src/logbridge/collection_queries.py` and `src/logbridge/collection_api.py` provide the monitoring and observed-source views.
- `src/logbridge/storage.py` stores and retrieves serialized events in SQLite.
- `src/logbridge/records.py` validates bounded text for declarative parsing and discovery. `src/logbridge/fingerprint.py` classifies structure and `src/logbridge/unknown_storage.py` manages the separate discovery tables.
- `src/logbridge/unknown_analysis.py` summarizes structural evidence in one retained group without modifying the database.
- `src/logbridge/unknown_queries.py` prepares bounded discovery views. `src/logbridge/unknown_api.py` serves them to `dashboard/studio.js` through the local API.
- `src/logbridge/mapping_evidence.py` counts compatible observations during opt-in analysis. `src/logbridge/candidate_mapping.py` evaluates that report and explains suggestions and unresolved fields.
- `src/logbridge/mapping_validation.py` checks draft assignments against a fresh sample snapshot. `dashboard/mapping-editor.js` holds the current choices in memory.
- `src/logbridge/registration.py` revalidates tested drafts for explicit approval. `registry_storage.py` stores immutable versions and approval history. `registry_api.py` serves inspection, downloads and confirmed changes.
- `src/logbridge/reprocessing.py` previews retained observations. `reprocessing_storage.py` saves derived events and history atomically. `reprocessing_api.py` exposes protected review operations.
- `src/logbridge/activation.py` manages version transitions. `registry_state.py` reads their history. `registry_runtime.py` builds validated parser snapshots.
- `src/logbridge/parser_generation.py` builds schema v1 and native column v2 drafts. `parser_testing.py` checks real parser outputs against source positions and unrelated controls. `dashboard/parser-draft.js` handles local review, preview and export.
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
