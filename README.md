# LogBridge

LogBridge is a Universal Log Pre-processing Framework inspired by Smart India Hackathon problem statement SIH26156. Its long-term goal is offline, vendor-agnostic security log normalization with adaptive parser generation, semantic integrity verification, and forensic traceability.

Version 0.1.0 provides a typed event model and offline parsers for Linux UFW, OpenSSH, and Nginx logs.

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

LogBridge runs offline and has no third-party runtime dependencies. To install development dependencies offline, point pip at a local wheelhouse containing the build and development dependencies and their transitive dependencies for your platform.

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

The parser accepts text records with a `BLOCK` or `ALLOW` marker. Other UFW verdicts and structured journal exports are outside its current scope. Timestamp recognition is limited to the supported text prefixes, and normalized timestamps have microsecond precision. The schema is specific to LogBridge v0.1.0.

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

## Repository layout

- `src/logbridge/event.py` defines the event model and JSON representation.
- `src/logbridge/parsers/` contains the parser interface and UFW, OpenSSH, and Nginx implementations. `src/logbridge/normalization.py` provides shared field conversions.
- `src/logbridge/cli.py` streams input files and writes JSON Lines.
- `datasets/samples/` contains synthetic UFW, OpenSSH, and Nginx logs.
- `tests/` contains automated tests.
- `pyproject.toml` holds packaging metadata, development dependencies, and tool configuration.
- `AGENTS.md` describes development standards and the intended architecture.

Use synthetic test data and keep sensitive logs, JSON Lines output containing raw logs, and credentials out of Git.
