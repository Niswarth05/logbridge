"""SQLite views of collector sessions and observed network sources."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

from logbridge.collection_monitor import STALE_AFTER_SECONDS
from logbridge.storage import connect_read_only

_PROVENANCE = (
    ("udp", "udp_event_provenance"),
    ("tcp", "tcp_event_provenance"),
)
_STATUSES = ("running", "stopped", "stale", "failed")
_COUNTERS = (
    "received",
    "accepted",
    "rejected",
    "dropped",
    "pending",
    "failed_persistence",
    "queue_dropped",
)


def _counter_columns(db: sqlite3.Connection) -> dict[str, str]:
    columns = {row[1] for row in db.execute("PRAGMA table_info(collector_sessions)")}
    return {
        key: (
            "received-accepted-rejected-dropped"
            if key == "pending"
            else key
            if key in columns
            else "0"
        )
        for key in _COUNTERS
    }


_STALENESS = timedelta(seconds=STALE_AFTER_SECONDS)
_ACTIVITY_MINUTES = 10
_LABEL_MAX_CHARS = 120
_LABEL_SCHEMA = """
CREATE TABLE IF NOT EXISTS source_labels (
    transport TEXT NOT NULL CHECK (transport IN ('udp', 'tcp')),
    observed_ip TEXT NOT NULL,
    label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 120),
    PRIMARY KEY (transport, observed_ip)
)
"""
_EFFECTIVE_STATUS = """
CASE WHEN status = 'running' AND ended_at IS NULL AND heartbeat_at < ?
     THEN 'stale' ELSE status END
"""


def _has_table(connection: sqlite3.Connection, table: str) -> bool:
    return (
        connection.execute(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?", (table,)
        ).fetchone()
        is not None
    )


def present_provenance_tables(
    connection: sqlite3.Connection,
) -> tuple[tuple[str, str], ...]:
    """Return known transport names and their existing provenance tables."""
    return tuple(
        (transport, table)
        for transport, table in _PROVENANCE
        if _has_table(connection, table)
    )


@contextmanager
def _snapshot(path: Path) -> Iterator[sqlite3.Connection]:
    with closing(connect_read_only(path)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("BEGIN")
        yield connection


def _parser_counts(
    connection: sqlite3.Connection, table: str, observed_ip: str | None = None
) -> Iterator[tuple[str | None, int]]:
    where = "WHERE provenance.sender_ip = ?" if observed_ip is not None else ""
    parameters = (observed_ip,) if observed_ip is not None else ()
    yield from connection.execute(
        f"""
        SELECT json_extract(events.event_json, '$.parser_id') AS parser, COUNT(*)
        FROM {table} AS provenance JOIN events USING (event_id)
        {where} GROUP BY parser ORDER BY parser
        """,
        parameters,
    )


def _add_source_details(
    connection: sqlite3.Connection,
    source: dict[str, object],
    table: str,
    observed_ip: str,
    *,
    limit: int,
    offset: int,
) -> dict[str, object]:
    source["parsers"] = {
        parser: count
        for parser, count in _parser_counts(connection, table, observed_ip)
        if parser is not None
    }
    source["session_ids"] = []
    source["session_count"] = 0
    if _has_table(connection, "collection_event_sessions"):
        source["session_count"] = connection.execute(
            f"""
            SELECT COUNT(DISTINCT links.session_id)
            FROM {table} AS provenance JOIN collection_event_sessions AS links USING (event_id)
            WHERE provenance.sender_ip = ?
            """,
            (observed_ip,),
        ).fetchone()[0]
        source["session_ids"] = [
            row[0]
            for row in connection.execute(
                f"""
                SELECT links.session_id
                FROM {table} AS provenance JOIN collection_event_sessions AS links USING (event_id)
                WHERE provenance.sender_ip = ?
                GROUP BY links.session_id
                ORDER BY MAX(provenance.received_at) DESC, links.session_id ASC
                LIMIT ? OFFSET ?
                """,
                (observed_ip, limit, offset),
            )
        ]
    return source


def list_sources(
    path: Path, limit: int, offset: int
) -> tuple[list[dict[str, object]], int]:
    """Page observed IP and transport pairs, most recently observed first."""
    with _snapshot(path) as connection:
        tables = present_provenance_tables(connection)
        if not tables:
            return [], 0
        totals = " UNION ALL ".join(
            f"SELECT COUNT(DISTINCT sender_ip) AS total FROM {table}"
            for _, table in tables
        )
        total = connection.execute(f"SELECT SUM(total) FROM ({totals})").fetchone()[0]
        sources = " UNION ALL ".join(
            f"""
            SELECT transport, sender_ip AS observed_ip, COUNT(*) AS accepted,
                   MIN(received_at) AS first_seen, MAX(received_at) AS last_seen
            FROM {table} GROUP BY transport, sender_ip
            """
            for _, table in tables
        )
        has_labels = _has_table(connection, "source_labels")
        label = "labels.label" if has_labels else "NULL"
        join = (
            "LEFT JOIN source_labels AS labels USING (transport, observed_ip)"
            if has_labels
            else ""
        )
        page = connection.execute(
            f"""
            SELECT sources.*, {label} AS label FROM ({sources}) AS sources {join}
            ORDER BY last_seen DESC, sources.transport ASC, sources.observed_ip ASC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        ).fetchall()
        table_by_transport = dict(tables)
        return [
            _add_source_details(
                connection,
                dict(row),
                table_by_transport[row["transport"]],
                row["observed_ip"],
                limit=5,
                offset=0,
            )
            for row in page
        ], total


def get_source(
    path: Path, transport: str, observed_ip: str, limit: int = 100, offset: int = 0
) -> dict[str, object] | None:
    """Look up an observed source and a page of its associated sessions."""
    with _snapshot(path) as connection:
        table = dict(present_provenance_tables(connection)).get(transport)
        if table is None:
            return None
        counts = connection.execute(
            f"""
            SELECT COUNT(*) AS accepted, MIN(received_at) AS first_seen,
                   MAX(received_at) AS last_seen
            FROM {table} WHERE sender_ip = ?
            """,
            (observed_ip,),
        ).fetchone()
        if not counts["accepted"]:
            return None
        label_row = None
        if _has_table(connection, "source_labels"):
            label_row = connection.execute(
                "SELECT label FROM source_labels WHERE transport = ? AND observed_ip = ?",
                (transport, observed_ip),
            ).fetchone()
        return _add_source_details(
            connection,
            {
                "transport": transport,
                "observed_ip": observed_ip,
                "label": label_row[0] if label_row else None,
                **dict(counts),
            },
            table,
            observed_ip,
            limit=limit,
            offset=offset,
        )


def set_source_label(
    path: Path, transport: str, observed_ip: str, label: str | None
) -> bool:
    """Write a display label for an existing source without modifying evidence."""
    if label is not None and (
        len(label) > _LABEL_MAX_CHARS or not label.strip() or not label.isprintable()
    ):
        raise ValueError("label must contain 1 to 120 printable characters")
    if not path.exists():
        raise FileNotFoundError("database does not exist")
    uri = f"{path.absolute().as_uri()}?mode=rw"
    with closing(sqlite3.connect(uri, uri=True)) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        table = dict(present_provenance_tables(connection)).get(transport)
        if (
            table is None
            or not connection.execute(
                f"SELECT 1 FROM {table} WHERE sender_ip = ? LIMIT 1", (observed_ip,)
            ).fetchone()
        ):
            connection.rollback()
            return False
        if label is not None:
            connection.execute(_LABEL_SCHEMA)
            connection.execute(
                """
                INSERT INTO source_labels (transport, observed_ip, label) VALUES (?, ?, ?)
                ON CONFLICT (transport, observed_ip) DO UPDATE SET label = excluded.label
                """,
                (transport, observed_ip, label),
            )
        elif _has_table(connection, "source_labels"):
            connection.execute(
                "DELETE FROM source_labels WHERE transport = ? AND observed_ip = ?",
                (transport, observed_ip),
            )
    return True


def list_sessions(
    path: Path, limit: int, offset: int
) -> tuple[list[dict[str, object]], int]:
    """Page persisted sessions and derive freshness from the recorded heartbeat."""
    cutoff = (datetime.now(UTC) - _STALENESS).isoformat(timespec="microseconds")
    with _snapshot(path) as connection:
        if not _has_table(connection, "collector_sessions"):
            return [], 0
        total = connection.execute(
            "SELECT COUNT(*) FROM collector_sessions"
        ).fetchone()[0]
        columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(collector_sessions)")
        }
        registry = (
            "registry_revision,registry_error"
            if {"registry_revision", "registry_error"} <= columns
            else "NULL AS registry_revision,NULL AS registry_error"
        )
        counters = ", ".join(
            f"{expr} AS {key}" for key, expr in _counter_columns(connection).items()
        )
        rows = connection.execute(
            f"""
            SELECT {registry},session_id, transport, listen_host, listen_port, started_at, heartbeat_at,
                   ended_at, {counters}, active_connections,
                   failure_code, {_EFFECTIVE_STATUS} AS status
            FROM collector_sessions ORDER BY started_at DESC, session_id ASC LIMIT ? OFFSET ?
            """,
            (cutoff, limit, offset),
        )
        return [dict(row) for row in rows], total


def list_diagnostics(
    path: Path, limit: int, offset: int
) -> tuple[list[dict[str, object]], int]:
    """Page sanitized diagnostic counts, newest occurrence first."""
    with _snapshot(path) as connection:
        if not _has_table(connection, "collection_diagnostics"):
            return [], 0
        total = connection.execute(
            "SELECT COUNT(*) FROM collection_diagnostics"
        ).fetchone()[0]
        rows = connection.execute(
            """
            SELECT diagnostics.diagnostic_id, diagnostics.session_id, diagnostics.timestamp,
                   diagnostics.code, diagnostics.count, sessions.transport
            FROM collection_diagnostics AS diagnostics
            LEFT JOIN collector_sessions AS sessions USING (session_id)
            ORDER BY diagnostics.timestamp DESC, diagnostics.diagnostic_id DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        )
        return [dict(row) for row in rows], total


def collection_stats(path: Path) -> dict[str, object]:
    """Return session counters, collection distributions, and ten UTC activity buckets."""
    now = datetime.now(UTC)
    cutoff = (now - _STALENESS).isoformat(timespec="microseconds")
    last_minute = now.replace(second=0, microsecond=0)
    first_minute = last_minute - timedelta(minutes=_ACTIVITY_MINUTES - 1)
    next_minute = last_minute + timedelta(minutes=1)
    buckets = {
        (first_minute + timedelta(minutes=index)).isoformat(timespec="minutes"): 0
        for index in range(_ACTIVITY_MINUTES)
    }
    totals = dict.fromkeys(_COUNTERS, 0)
    statuses = dict.fromkeys(_STATUSES, 0)
    by_parser: dict[str, int] = {}
    by_transport: dict[str, int] = {}
    active_tcp_connections = 0
    with _snapshot(path) as connection:
        if _has_table(connection, "collector_sessions"):
            counters = ", ".join(
                f"SUM({expr}) AS {key}"
                for key, expr in _counter_columns(connection).items()
            )
            for state in connection.execute(
                f"""
                SELECT {_EFFECTIVE_STATUS} AS effective_status, COUNT(*) AS sessions,
                       {counters},
                       COALESCE(SUM(active_connections) FILTER (WHERE transport = 'tcp'), 0)
                           AS tcp_connections
                FROM collector_sessions GROUP BY effective_status
                """,
                (cutoff,),
            ):
                statuses[state["effective_status"]] = state["sessions"]
                for counter in _COUNTERS:
                    totals[counter] += state[counter]
                if state["effective_status"] == "running":
                    active_tcp_connections += state["tcp_connections"]

        for transport, table in present_provenance_tables(connection):
            by_transport[transport] = 0
            for parser, count in _parser_counts(connection, table):
                by_transport[transport] += count
                if parser is not None:
                    by_parser[parser] = by_parser.get(parser, 0) + count
            for minute, count in connection.execute(
                f"""
                SELECT SUBSTR(received_at, 1, 16) || '+00:00' AS minute, COUNT(*)
                FROM {table} WHERE received_at >= ? AND received_at < ? GROUP BY minute
                """,
                (first_minute.isoformat(), next_minute.isoformat()),
            ):
                if minute in buckets:
                    buckets[minute] += count
    return {
        **totals,
        "statuses": statuses,
        "active_tcp_connections": active_tcp_connections,
        "by_parser": by_parser,
        "by_transport": by_transport,
        "activity": [
            {"minute": minute, "accepted": count} for minute, count in buckets.items()
        ],
    }


def event_transport_details(path: Path, event_id: str) -> dict[str, object] | None:
    """Look up observed peer metadata and byte information for the event inspector."""
    with _snapshot(path) as connection:
        has_sessions = _has_table(connection, "collection_event_sessions")
        session_id = "links.session_id" if has_sessions else "NULL"
        join = (
            "LEFT JOIN collection_event_sessions AS links USING (event_id)"
            if has_sessions
            else ""
        )
        for _, table in present_provenance_tables(connection):
            row = connection.execute(
                f"""
                SELECT provenance.sender_ip AS observed_ip, provenance.sender_port AS peer_port,
                       provenance.transport, provenance.received_at, provenance.payload,
                       {session_id} AS session_id
                FROM {table} AS provenance {join} WHERE provenance.event_id = ?
                """,
                (event_id,),
            ).fetchone()
            if row is not None:
                details = dict(row)
                payload = details.pop("payload")
                details["payload_bytes"] = len(payload)
                details["payload_sha256"] = sha256(payload).hexdigest()
                return details
    return None
