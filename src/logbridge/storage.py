"""SQLite persistence for serialized LogBridge events."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from hashlib import sha256
from pathlib import Path

_CREATE_EVENTS = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT NOT NULL PRIMARY KEY,
    event_json TEXT NOT NULL,
    sha256 TEXT
)
"""


@contextmanager
def open_event_database(path: Path) -> Iterator[sqlite3.Connection]:
    """Open a writable event database, adding digest storage when needed."""
    with closing(sqlite3.connect(path.absolute())) as connection:
        with connection:
            # Serialize schema changes across concurrent ingestion processes.
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(_CREATE_EVENTS)
            columns = connection.execute("PRAGMA table_info(events)").fetchall()
            if not any(column[1] == "sha256" for column in columns):
                connection.execute("ALTER TABLE events ADD COLUMN sha256 TEXT")
        yield connection


def event_sha256(event_json: str) -> str:
    """Hash the UTF-8 serialization exactly as saved, before line framing."""
    return sha256(event_json.encode("utf-8")).hexdigest()


def insert_event(
    connection: sqlite3.Connection, event_id: str, event_json: str
) -> None:
    """Commit the serialized event and its digest, rejecting duplicate IDs."""
    with connection:
        connection.execute(
            "INSERT INTO events (event_id, event_json, sha256) VALUES (?, ?, ?)",
            (event_id, event_json, event_sha256(event_json)),
        )


def connect_read_only(path: Path) -> sqlite3.Connection:
    """Connect to an existing database in read-only mode."""
    if not path.exists():
        raise FileNotFoundError("database does not exist")
    uri = f"{path.absolute().as_uri()}?mode=ro"
    return sqlite3.connect(uri, uri=True)


def load_event(path: Path, event_id: str) -> str | None:
    """Look up an event by ID without creating or modifying the database."""
    with closing(connect_read_only(path)) as connection:
        row = connection.execute(
            "SELECT event_json FROM events WHERE event_id = ?",
            (event_id,),
        ).fetchone()
    return row[0] if row is not None else None


def load_event_with_digest(path: Path, event_id: str) -> tuple[str, str | None] | None:
    """Read the unmodified event and optional digest in one SQLite snapshot."""
    with closing(connect_read_only(path)) as connection:
        connection.row_factory = sqlite3.Row
        # Selecting the row also works when a legacy schema lacks sha256.
        row = connection.execute(
            "SELECT * FROM events WHERE event_id = ?", (event_id,)
        ).fetchone()
    if row is None:
        return None
    digest = row["sha256"] if "sha256" in row.keys() else None
    return row["event_json"], digest
