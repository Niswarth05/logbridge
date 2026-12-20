# Security guidance for LogBridge

LogBridge 0.5.0.dev0 is an offline investigation tool for **one trusted operator on a private workstation**. Anyone who can run a client on the same loopback interface may be able to read records, obtain a CSRF token and change state, including parser activation. Use a dedicated VM if other users or processes on the host are untrusted.

## Run locally

- Use a nonprivileged account and a trusted installation. Keep the application, parser directories and database parent directory under operator control. Use a local filesystem, a private directory (0700) and owner-only data files (0600). Review ACLs and pre-existing permissions. New databases and CLI registry exports request 0600 on POSIX. LogBridge leaves existing permissions intact.
- Keep the dashboard at `127.0.0.1`. Do not publish the port, forward it through a proxy or run a public ASGI server. Use the bundled offline dashboard and Swagger assets. Stop the server when finished.
- Leave UDP and TCP on loopback. Both transports are plaintext and lack sender authentication. Anyone able to send traffic to the listener can supply misleading records. A TCP acknowledgement does not establish durable ingestion.
- Keep unknown retention off unless needed. Review approved parser rules, test results and explicit activation separately. Check available space, database growth and collector drops. Event history and audit rows have no automatic disk quota.

For a private local example, run from the project root with the API extra installed.

```sh
umask 077
private_dir=$(mktemp -d "$HOME/logbridge.XXXXXXXX")
db="$private_dir/events.sqlite3"
logbridge parse datasets/samples/nginx.log --parser nginx --db "$db" >/dev/null
logbridge serve --db "$db"
```

## Handle sensitive information

Original messages, rejected samples, request targets, IP addresses, usernames, filenames, labels, headers and query strings can reveal identities or credentials. Search projections, exports, backups, SQLite journals and temporary files may also contain sensitive values. Use OS storage protection, including for temporary space and swap. Keep evidence outside source control, web roots, shared folders and synchronized drives. Apply your retention policy to all copies. Eviction does not guarantee erasure.

Browser history can include filters. Use a trusted browser profile without untrusted extensions. Treat screenshots, terminal scrollback, redirected JSON, downloaded definitions, review notes and clipboard history as sensitive. Copying an original record can restore hidden characters escaped on screen. Never paste it into a command interpreter. Use synthetic examples when requesting support.

## Back up and restore

Use the [SQLite online backup API](https://www.sqlite.org/backup.html) for a consistent committed snapshot. A copy of the main file alone can omit committed changes held in a [write-ahead log](https://www.sqlite.org/wal.html). Leave live journal, WAL and shared-memory files under SQLite's control. A snapshot excludes uncommitted batches and pending previews. Stop producers and drain collectors first if you need a precise cutover.

With `db` set to the existing database, use a fresh private destination. Protect the resulting backup like the original.

```sh
umask 077
backup_dir=$(mktemp -d "$HOME/logbridge-backup.XXXXXXXX") || exit 1
python3 - "$db" "$backup_dir/events.sqlite3" <<'PY'
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

source, target = map(Path, sys.argv[1:])
with closing(sqlite3.connect(source.resolve(strict=True).as_uri() + "?mode=ro", uri=True)) as src:
    target.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(target.as_uri() + "?mode=rw", uri=True)) as dst:
        src.backup(dst)
        if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise SystemExit("Backup failed the SQLite integrity check")
        if dst.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise SystemExit("Backup contains inconsistent references")
print("Snapshot checks passed")
PY
```

Accept a snapshot only after successful completion. Periodically rehearse restoration in a fresh private directory. Stop writers and the server before switching to a restored copy. Keep the old database with its sidecars separate. Compare expected counts, inspect registry history and run `logbridge verify EVENT_ID --db PATH` on known events. Investigate mismatches before resuming collection. SQLite checks test database consistency. Event verification compares saved JSON bytes with the saved digest. A writer who changes both can make them agree. Neither check authenticates the sender.

## Report a security concern privately

No dedicated security contact or response deadline is published here. Use the project's private vulnerability reporting option if enabled, or contact a maintainer through an established private channel. If neither is available, request a private contact without publishing sensitive details. Include the affected version, environment, expected and observed behavior, impact and a minimal synthetic reproduction. Exclude real logs, databases, tokens, paths and credentials. Coordinate public disclosure with maintainers after remediation.

See the [threat model](docs/security/threat-model.md) and [Stage 7B.3 review and test results](docs/security/security-review.md).
