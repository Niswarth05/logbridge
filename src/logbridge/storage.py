"""SQLite persistence for serialized LogBridge events."""

import os
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import closing, contextmanager
from hashlib import sha256
from pathlib import Path
from typing import Literal

from logbridge.event_index import initialize_index, project

_CREATE_EVENTS = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT NOT NULL PRIMARY KEY,
    event_json TEXT NOT NULL,
    sha256 TEXT
)
"""


def connect_writer(path: Path) -> sqlite3.Connection:
    """Create private databases without changing the process umask or existing modes.

    SQLite opens the already-created file in read/write mode. It must not
    recreate it with broader permissions if the path disappears between opens.
    Operators must control the containing directory.
    """
    path = path.absolute()
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    except FileExistsError:
        pass
    except OSError as error:
        raise sqlite3.OperationalError("Cannot create event database.") from error
    else:
        os.close(fd)
    return sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)


@contextmanager
def open_event_database(path: Path) -> Iterator[sqlite3.Connection]:
    """Open a writable event database, adding digest storage when needed."""
    with closing(connect_writer(path)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        with connection:
            # Serialize schema changes across concurrent ingestion processes.
            connection.execute("BEGIN IMMEDIATE")
            initialize_event_table(connection)
        yield connection


def initialize_event_table(connection: sqlite3.Connection) -> None:
    """Prepare the event schema inside a caller-owned write transaction."""
    connection.execute(_CREATE_EVENTS)
    columns = connection.execute("PRAGMA table_info(events)").fetchall()
    if not any(column[1] == "sha256" for column in columns):
        connection.execute("ALTER TABLE events ADD COLUMN sha256 TEXT")
    initialize_index(connection)


def event_sha256(event_json: str) -> str:
    """Hash the UTF-8 serialization exactly as saved, before line framing."""
    return sha256(event_json.encode("utf-8")).hexdigest()


def insert_event(
    connection: sqlite3.Connection, event_id: str, event_json: str
) -> None:
    """Commit the serialized event and its digest, rejecting duplicate IDs."""
    with connection:
        insert_events(connection, ((event_id, event_json),))


def insert_events(
    connection: sqlite3.Connection, events: Iterable[tuple[str, str]]
) -> None:
    """Insert event payloads and digests inside a caller-owned transaction."""
    for event_id, payload in events:
        row = connection.execute(
            "INSERT INTO events (event_id, event_json, sha256) VALUES (?, ?, ?)",
            (event_id, payload, event_sha256(payload)),
        )
        if row.rowcount != 1:
            raise sqlite3.IntegrityError("event insertion was skipped")
        project(connection, event_id)


def connect_read_only(path: Path) -> sqlite3.Connection:
    """Connect to an existing database in read-only mode."""
    if not path.exists():
        raise FileNotFoundError("database does not exist")
    uri = f"{path.absolute().as_uri()}?mode=ro"
    return sqlite3.connect(uri, uri=True)


def has_events_table(connection: sqlite3.Connection) -> bool:
    """Check whether the event store has been initialized."""
    return (
        connection.execute(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'events'"
        ).fetchone()
        is not None
    )


def load_event(path: Path, event_id: str) -> str | None:
    """Look up an event by ID without creating or modifying the database."""
    with closing(connect_read_only(path)) as connection:
        if not has_events_table(connection):
            return None
        row = connection.execute(
            "SELECT event_json FROM events WHERE event_id = ?",
            (event_id,),
        ).fetchone()
    return row[0] if row is not None else None


def load_event_with_digest(path: Path, event_id: str) -> tuple[str, str | None] | None:
    """Read the unmodified event and optional digest in one SQLite snapshot."""
    with closing(connect_read_only(path)) as connection:
        if not has_events_table(connection):
            return None
        connection.row_factory = sqlite3.Row
        # Selecting the row also works when a legacy schema lacks sha256.
        row = connection.execute(
            "SELECT * FROM events WHERE event_id = ?", (event_id,)
        ).fetchone()
    if row is None:
        return None
    digest = row["sha256"] if "sha256" in row.keys() else None
    return row["event_json"], digest


def verify_event(
    path: Path, event_id: str
) -> Literal["verified", "mismatch", "missing_digest"] | None:
    """Compare the saved serialization to its digest, or return None for an absent event."""
    record = load_event_with_digest(path, event_id)
    if record is None:
        return None
    event_json, digest = record
    if digest is None:
        return "missing_digest"
    if not isinstance(event_json, str) or event_sha256(event_json) != digest:
        return "mismatch"
    return "verified"
