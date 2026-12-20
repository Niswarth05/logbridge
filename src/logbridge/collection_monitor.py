"""Persist collector lifecycle, heartbeat counters and sanitized diagnostics."""

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from time import monotonic
from typing import Literal
from uuid import uuid4

HEARTBEAT_SECONDS = 1.0
STALE_AFTER_SECONDS = 15
DIAGNOSTIC_LIMIT = 500

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS collector_sessions (
        session_id TEXT NOT NULL PRIMARY KEY,
        transport TEXT NOT NULL CHECK (transport IN ('udp', 'tcp')),
        listen_host TEXT NOT NULL,
        listen_port INTEGER NOT NULL CHECK (listen_port BETWEEN 0 AND 65535),
        started_at TEXT NOT NULL,
        heartbeat_at TEXT NOT NULL,
        ended_at TEXT,
        received INTEGER NOT NULL DEFAULT 0,
        accepted INTEGER NOT NULL DEFAULT 0,
        rejected INTEGER NOT NULL DEFAULT 0,
        dropped INTEGER NOT NULL DEFAULT 0,
        active_connections INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL CHECK (status IN ('running', 'stopped', 'failed')),
        failure_code TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS collection_event_sessions (
        event_id TEXT NOT NULL PRIMARY KEY REFERENCES events (event_id),
        session_id TEXT NOT NULL REFERENCES collector_sessions (session_id)
    )""",
    """CREATE INDEX IF NOT EXISTS collection_event_sessions_by_session
        ON collection_event_sessions (session_id, event_id)""",
    """CREATE INDEX IF NOT EXISTS collector_sessions_by_start
        ON collector_sessions (started_at DESC, session_id)""",
    """CREATE TABLE IF NOT EXISTS collection_diagnostics (
        diagnostic_id INTEGER PRIMARY KEY,
        session_id TEXT NOT NULL REFERENCES collector_sessions (session_id),
        timestamp TEXT NOT NULL,
        code TEXT NOT NULL,
        count INTEGER NOT NULL CHECK (count > 0)
    )""",
)


@dataclass(slots=True)
class CollectorStats:
    """Disposition counters for messages handled by the receiver."""

    received: int = 0
    accepted: int = 0
    rejected: int = 0
    dropped: int = 0
    failed_persistence: int = 0
    queue_dropped: int = 0

    @property
    def pending(self) -> int:
        """Received work still awaiting disposition. Dropped includes write failures."""
        return self.received - self.accepted - self.rejected - self.dropped


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def initialize_monitor_tables(connection: sqlite3.Connection) -> None:
    """Add monitoring tables within the caller's SQLite transaction."""
    for statement in _SCHEMA:
        connection.execute(statement)
    columns = {
        row[1] for row in connection.execute("PRAGMA table_info(collector_sessions)")
    }
    for name in ("failed_persistence", "queue_dropped"):
        if name not in columns:
            connection.execute(
                f"ALTER TABLE collector_sessions ADD COLUMN {name} INTEGER DEFAULT 0 NOT NULL"
            )
    if "registry_revision" not in columns:
        connection.execute(
            "ALTER TABLE collector_sessions ADD COLUMN registry_revision INTEGER"
        )
    if "registry_error" not in columns:
        connection.execute(
            "ALTER TABLE collector_sessions ADD COLUMN registry_error TEXT"
        )


def _record_diagnostics(
    connection: sqlite3.Connection,
    session_id: str,
    timestamp: str,
    diagnostics: Mapping[str, int],
) -> None:
    connection.executemany(
        """INSERT INTO collection_diagnostics
            (session_id, timestamp, code, count) VALUES (?, ?, ?, ?)""",
        ((session_id, timestamp, code, count) for code, count in diagnostics.items()),
    )
    connection.execute(
        """DELETE FROM collection_diagnostics WHERE diagnostic_id <= (
            SELECT diagnostic_id FROM collection_diagnostics
            ORDER BY diagnostic_id DESC LIMIT 1 OFFSET ?
        )""",
        (DIAGNOSTIC_LIMIT,),
    )


class CollectionSession:
    """Maintain one collector run on the collector's SQLite writer connection."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        transport: Literal["tcp", "udp"],
        listen_host: str,
        listen_port: int,
        *,
        failure_code: str | None = None,
    ) -> None:
        self._connection = connection
        self.registry_revision: int | None = None
        self.registry_error: str | None = None
        self.session_id = str(uuid4())
        now = _utc_now()
        with connection:
            connection.execute(
                """INSERT INTO collector_sessions
                    (session_id, transport, listen_host, listen_port, started_at,
                     heartbeat_at, status, ended_at, failure_code)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    self.session_id,
                    transport,
                    listen_host,
                    listen_port,
                    now,
                    now,
                    "failed" if failure_code else "running",
                    now if failure_code else None,
                    failure_code,
                ),
            )
            if failure_code is not None:
                _record_diagnostics(connection, self.session_id, now, {failure_code: 1})
        self._next_heartbeat = monotonic() + HEARTBEAT_SECONDS

    def heartbeat_due(self) -> bool:
        """Return whether the next snapshot interval has elapsed."""
        return monotonic() >= self._next_heartbeat

    def record(
        self,
        stats: CollectorStats,
        active_connections: int,
        diagnostics: Mapping[str, int],
        *,
        status: Literal["running", "stopped", "failed"] = "running",
        failure_code: str | None = None,
    ) -> None:
        """Persist a coherent snapshot and a batch of diagnostic counts."""
        now = _utc_now()
        ended_at = None if status == "running" else now
        connection = self._connection
        with connection:
            connection.execute(
                """UPDATE collector_sessions SET
                    heartbeat_at = ?, ended_at = ?, received = ?, accepted = ?,
                    rejected = ?, dropped = ?, active_connections = ?, status = ?,
                    failure_code = ?,registry_revision=?,registry_error=?, failed_persistence=?,queue_dropped=? WHERE session_id = ?""",
                (
                    now,
                    ended_at,
                    stats.received,
                    stats.accepted,
                    stats.rejected,
                    stats.dropped,
                    active_connections,
                    status,
                    failure_code,
                    self.registry_revision,
                    self.registry_error,
                    stats.failed_persistence,
                    stats.queue_dropped,
                    self.session_id,
                ),
            )
            if diagnostics:
                _record_diagnostics(connection, self.session_id, now, diagnostics)
        self._next_heartbeat = monotonic() + HEARTBEAT_SECONDS
