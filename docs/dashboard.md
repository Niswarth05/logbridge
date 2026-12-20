# Local dashboard, imports and Linux lab

Run from the repository root after [installation](quickstart.md) with the virtual environment active. Use the API extra for browser examples. Use a new database for each independent exercise.

## Run the local dashboard and API

Choose the database at startup. Use a fresh directory for this example.

```sh
db="$(mktemp -d)/events.sqlite3"
logbridge parse datasets/samples/mixed.log --parser auto --db "$db" || test "$?" -eq 1
logbridge serve --db "$db"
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

Swagger UI 5.36.0 and the dashboard load all assets from the local server. The Swagger page reads the local OpenAPI document and executes requests against the same server. `/redoc` redirects to `/docs`. The packaged Swagger UI directory includes the upstream license and third-party notices. [Swagger UI](http://127.0.0.1:8000/docs) · [OpenAPI specification](http://127.0.0.1:8000/openapi.json) · [Vendored asset details](../src/logbridge/swagger_ui/VENDOR.md)

Event search uses the CLI filters with underscore-separated names and also accepts `category`, `has_warnings`, and `import_id`. It caps each page at 100 records and returns the total number of matches. Verification reports `verified`, `mismatch`, or `missing_digest` for an existing event. API errors include a code and message.

## Import a log file from the browser

Use the running dashboard above. Open **Import** in the sidebar and drop or choose `datasets/samples/mixed.log`. Leave the parser on **Automatic detection** and select **Preview file**. The synthetic sample shows five input records, four valid events, and a diagnostic for line 2. The warning count is the sum of validation warnings across valid events.

Review the normalized sample and diagnostics, then check the confirmation box and select **Import events**. **View imported events** opens Events filtered to that batch. The inspector lists the original filename and line number, file SHA-256, import timestamp, selected parser mode, and batch counts. Commit creates the configured SQLite database if the path is still missing. Preview leaves the database unchanged.

LogBridge stores exactly the prepared event payloads and their SHA-256 digests in one transaction with the provenance. The provenance is stored separately from event JSON, so CLI retrieval and digest verification keep their existing behavior. Identical uploaded bytes match a previous browser import regardless of filename or parser selection. Intentional reimport requires a separate confirmation. Logs ingested through the CLI lack a file-level digest for duplicate detection.

Uploads use uncompressed UTF-8 text with one record per LF or CRLF line. LogBridge rejects invalid UTF-8 and binary control characters, and displays uploaded text without interpreting it as HTML. The body limit is 10 MiB by default. Set `LOGBRIDGE_UPLOAD_LIMIT_BYTES` to a smaller positive byte count at startup to reduce it. The body has 30 seconds to arrive. Files may contain up to 10,000 records, and lines over 64 KiB are rejected individually. Preview returns up to 20 events within a 512 KiB sample budget and up to 100 diagnostics. Each server process allows two simultaneous uploads and holds up to eight previews with a combined serialized payload budget of 32 MiB. Previews expire after ten minutes and are lost on server restart.

The browser uses `GET /api/v1/imports/csrf`, then `POST /api/v1/imports/preview?parser=auto` with the raw file body, `Content-Type: application/octet-stream`, and a percent-encoded original filename in `X-LogBridge-Filename`. Commit uses `POST /api/v1/imports/{import_id}/commit` with JSON `{"allow_duplicate": false}`. Set that flag to `true` only after confirming reimport. `DELETE /api/v1/imports/{import_id}` discards a preview. Mutating requests require an exact same-origin `Origin` and the token in `X-LogBridge-CSRF`.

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
