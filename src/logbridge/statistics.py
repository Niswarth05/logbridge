"""Read-only aggregates over normalized event data in SQLite."""

import sqlite3
from contextlib import closing
from pathlib import Path

from logbridge.event_index import indexed
from logbridge.storage import connect_read_only, has_events_table

_TOTALS = """
SELECT
    COUNT(*),
    COUNT(*) FILTER (WHERE json_extract(event_json, '$.category') = 'authentication'
                    AND json_extract(event_json, '$.outcome') = 'success'),
    COUNT(*) FILTER (WHERE json_extract(event_json, '$.category') = 'authentication'
                    AND json_extract(event_json, '$.outcome') = 'failure'),
    COUNT(*) FILTER (WHERE json_extract(event_json, '$.event_type') = 'firewall'
                    AND json_extract(event_json, '$.action') = 'block'),
    COUNT(*) FILTER (WHERE json_array_length(event_json, '$.validation_warnings') > 0)
FROM events
"""


_INDEX_TOTALS = """
SELECT COUNT(*),
       COUNT(*) FILTER (WHERE category='authentication' AND outcome='success'),
       COUNT(*) FILTER (WHERE category='authentication' AND outcome='failure'),
       COUNT(*) FILTER (WHERE event_type='firewall' AND action='block'),
       COUNT(*) FILTER (WHERE has_warnings)
FROM event_search
"""


def _group_counts(
    connection: sqlite3.Connection, field: str, fast: bool
) -> dict[str, int]:
    # Only the three fixed field names below are interpolated.
    source = "event_search" if fast else "events"
    key = field if fast else f"json_extract(event_json,'$.{field}')"
    rows = connection.execute(
        f"""SELECT {key} AS value, COUNT(*)
        FROM {source} WHERE {key} IS NOT NULL GROUP BY value ORDER BY value""",
    )
    return {str(value): count for value, count in rows}


def event_statistics(path: Path) -> dict[str, object]:
    """Return aggregate counts from one database snapshot."""
    total = successes = failures = blocked = warnings = 0
    by_parser: dict[str, int] = {}
    by_event_type: dict[str, int] = {}
    by_status: dict[str, int] = {}
    with closing(connect_read_only(path)) as connection:
        connection.execute("BEGIN")
        if has_events_table(connection):
            fast = indexed(connection)
            total, successes, failures, blocked, warnings = connection.execute(
                _INDEX_TOTALS if fast else _TOTALS
            ).fetchone()
            by_parser = _group_counts(connection, "parser_id", fast)
            by_event_type = _group_counts(connection, "event_type", fast)
            by_status = _group_counts(connection, "http_status", fast)
    return {
        "total_events": total,
        "by_parser": by_parser,
        "by_event_type": by_event_type,
        "authentication": {"success": successes, "failure": failures},
        "blocked_firewall_events": blocked,
        "http_status_distribution": by_status,
        "events_with_validation_warnings": warnings,
    }
