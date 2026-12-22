# File parsing and event search

Run from the repository root after [installation](quickstart.md) with the virtual environment active. Use a new database for each independent exercise.

## Parse a UFW log file

Select the UFW parser explicitly.

```sh
python -m logbridge parse datasets/samples/ufw.log --parser ufw
```

The CLI reads UTF-8 files one line at a time. All file parsers enforce 64 KiB per record including the line ending. The CLI drains an oversized line, reports it once and continues. It writes a JSON Lines event for each usable record and preserves the original text, including any line ending, in `raw_log`. Validation warnings appear in the event. For unusable records, stderr reports the input path and line number, and processing continues. Exit status `0` means every record was processed, `1` indicates an input or record failure, and `2` indicates invalid command usage.

The [synthetic datasets](../datasets/samples/README.md) include successful, incomplete, and malformed records. Parsing `ufw-malformed.log` demonstrates both stderr errors and an event with recoverable field errors.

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

The SSH parser matches the exact `sshd` and `sshd-session` program tags, with an optional PID, followed by an `Accepted` or `Failed` SSH2 attempt for `password` or `publickey`. It accepts bare program tags and tags following a traditional syslog or ISO timestamp. Authentication fields require one or more ASCII spaces or horizontal tabs, including between `invalid`, `user` and the username. Usernames are single tokens. A missing token, a line break between fields or a key description on a password attempt fails parsing. The parser preserves the original line and spacing. An optional trailing public-key description is preserved in `unmapped_fields.public_key_description`. Standalone `Invalid user` notices, session notices, and unrelated records produce stderr diagnostics without emitting an event. [OpenSSH authentication log format](https://github.com/openssh/openssh-portable/blob/master/auth.c)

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

Review definitions and test representative records before enabling a parser directory. A definition declares literal detection conditions, delimiter or key-value extraction, and typed mappings into the existing event model. [Definition format and limits](parser-definitions.md)

```sh
definitions=datasets/samples/declarative/definitions
logbridge parser validate "$definitions/lab-firewall.json"
logbridge parser test "$definitions/lab-firewall.json" datasets/samples/declarative/firewall.txt
logbridge parser list --parser-dir "$definitions"
logbridge parse datasets/samples/declarative/gateway.txt --parser lab-gateway --parser-dir "$definitions"
logbridge parse datasets/samples/declarative/auth.txt --parser auto --parser-dir "$definitions" --db events.sqlite3
logbridge search --db events.sqlite3 --parser lab-auth
```

Use `logbridge parser validate-semantics DEFINITION EXPECTATIONS [--json]` for a separate [comparison against independent labels](semantic-validation.md). It exits 0 for a complete match, 1 for a failure, 2 for invalid inputs and 3 for insufficient evidence.

`parser validate` prints the parser ID and revision. Testing prints ordinary event JSON Lines and sends record errors to stderr. It has no database option. Listing prints the installed built-ins and any definitions loaded from the supplied directory. Definition and selection errors exit with status 2, and record failures exit with status 1.

The collectors accept the same explicit directory. Choose a custom ID or use `auto` to check built-in and approved custom parsers together. [UDP and TCP collection](collection.md#collect-udp-syslog)

```sh
logbridge collect --transport tcp --parser auto --parser-dir "$definitions" --db events.sqlite3
```

The synthetic examples cover a delimited firewall verdict, key-value gateway activity, and delimited authentication. The firewall definition maps `DENY` to `block`. The gateway's `peer` address stays unmapped because its role is unspecified. The authentication example preserves an offset-less timestamp and reports the ambiguity. Stored custom events use the same search and digest verification as built-in events.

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
