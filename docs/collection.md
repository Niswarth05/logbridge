# Syslog collection and monitoring

Run from the repository root after [installation](quickstart.md) with the virtual environment active. Use the API extra for browser examples. Use a new database for each independent exercise.

## Collect UDP Syslog

Start the collector in one terminal. It binds to `127.0.0.1:1514` by default and writes to the specified SQLite database.

```sh
logbridge collect --transport udp --host 127.0.0.1 --port 1514 --parser auto --db events.sqlite3
```

`make collect` uses the same defaults. Override `DB`, `SYSLOG_HOST`, `SYSLOG_PORT`, or `COLLECT_PARSER` as needed. The listen address can be an IPv4 or IPv6 literal, and port `0` requests an available port from the OS. Select `auto`, a built-in ID, an active registered ID or a definition from `--parser-dir`. The collector accepts one parser-compatible UTF-8 record per datagram, including conventional priority-prefixed BSD Syslog records. General RFC 5424 envelope and structured-data parsing is outside this stage.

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
