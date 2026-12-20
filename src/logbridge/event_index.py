"""Rebuildable search columns. Original event JSON is always authoritative."""

import re
import sqlite3

from logbridge.normalization import normalize_iso_timestamp

_ISO_INSTANT = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}"
    r"(?::[0-9]{2}(?:\.[0-9]{1,6})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})"
)


def time_key(value: object) -> str | None:
    if not isinstance(value, str) or not _ISO_INSTANT.fullmatch(value):
        return None
    timestamp, _ = normalize_iso_timestamp(value)
    return timestamp.isoformat(timespec="microseconds") if timestamp else None


# No affinity on the extracted columns. Preserve json_extract type comparisons
# even when a legacy event has an unexpected (but valid JSON) value.
_FIELDS = (
    "parser_id",
    "event_type",
    "category",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "network_protocol",
    "outcome",
    "action",
    "http_status",
)
_COLUMNS = ", ".join(_FIELDS)
_VALUES = ", ".join(f"json_extract(event_json,'$.{key}')" for key in _FIELDS)
_PROJECT = f"""
INSERT INTO event_search(event_id,time_key,has_warnings,{_COLUMNS})
SELECT event_id,logbridge_time_key(json_extract(event_json,'$.normalized_timestamp')),
       coalesce(json_array_length(event_json,'$.validation_warnings'),0)>0,{_VALUES}
FROM events WHERE json_valid(event_json)
"""
_ORDER = "time_key DESC,event_id ASC"


def indexed(db: sqlite3.Connection) -> bool:
    """Use only a complete projection inside the reader's current snapshot.

    Triggers remove obsolete entries even for writes by earlier versions.
    Such writers never add entries, so any missing rows force JSON fallback.
    """
    if not db.execute(
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='event_search'"
    ).fetchone():
        return False
    return bool(
        db.execute(
            "SELECT (SELECT count(*) FROM events)=(SELECT count(*) FROM event_search)"
        ).fetchone()[0]
    )


def initialize_index(db: sqlite3.Connection) -> None:
    """Backfill missing keys atomically on writable initialization only."""
    db.create_function("logbridge_time_key", 1, time_key, deterministic=True)
    db.execute(f"""CREATE TABLE IF NOT EXISTS event_search(
        event_id TEXT PRIMARY KEY, time_key TEXT, has_warnings INTEGER, {_COLUMNS}
    ) WITHOUT ROWID""")
    # Plain SQLite clients need no Python functions for inserts or tamper checks.
    # UPDATE OR REPLACE may also displace an existing destination key.
    for operation, condition in (
        ("INSERT", "=NEW.event_id"),
        ("UPDATE", "IN (OLD.event_id, NEW.event_id)"),
        ("DELETE", "=OLD.event_id"),
    ):
        db.execute(f"""CREATE TRIGGER IF NOT EXISTS event_search_{operation}
            AFTER {operation} ON events BEGIN
            DELETE FROM event_search WHERE event_id {condition};
            END""")
    if not indexed(db):
        db.execute(
            _PROJECT
            + " AND event_id NOT IN (SELECT event_id FROM event_search) AND event_id IS NOT NULL"
        )
    db.execute(f"CREATE INDEX IF NOT EXISTS event_by_time ON event_search({_ORDER})")
    for field in ("parser_id", "source_ip", "http_status"):
        db.execute(f"""CREATE INDEX IF NOT EXISTS event_by_{field}
            ON event_search({field},{_ORDER}) WHERE {field} IS NOT NULL""")


def project(db: sqlite3.Connection, event_id: str) -> None:
    """Populate one row in the transaction containing its immutable payload."""
    db.execute(_PROJECT + " AND event_id=?", (event_id,))
