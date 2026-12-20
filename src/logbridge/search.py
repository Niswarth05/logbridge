"""Read-only filtering of the saved event JSON, independent of the CLI."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path

from logbridge.collection_queries import present_provenance_tables
from logbridge.event_index import indexed, time_key
from logbridge.storage import connect_read_only, has_events_table

_EQUALITY_FIELDS = (
    ("parser", "parser_id"),
    ("source_ip", "source_ip"),
    ("destination_ip", "destination_ip"),
    ("source_port", "source_port"),
    ("destination_port", "destination_port"),
    ("event_type", "event_type"),
    ("category", "category"),
    ("protocol", "network_protocol"),
    ("outcome", "outcome"),
    ("http_status", "http_status"),
    ("action", "action"),
)
_SQLITE_MAX_INTEGER = 2**63 - 1  # Max value SQLite accepts as an INTEGER parameter.
_RANGES = (
    ("source_port", 0, 65535),
    ("destination_port", 0, 65535),
    ("http_status", 100, 599),
    ("limit", 1, _SQLITE_MAX_INTEGER),
    ("offset", 0, _SQLITE_MAX_INTEGER),
)


def _option(field: str) -> str:
    return "--" + field.replace("_", "-")


@dataclass(frozen=True, slots=True, kw_only=True)
class EventQuery:
    """Validated filters and pagination for searching a LogBridge database."""

    parser: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    event_type: str | None = None
    category: str | None = None
    protocol: str | None = None
    outcome: str | None = None
    http_status: int | None = None
    action: str | None = None
    has_warnings: bool | None = None
    import_id: str | None = None
    collection_session: str | None = None
    observed_ip: str | None = None
    transport: str | None = None
    since: str | None = None
    until: str | None = None
    limit: int = 100
    offset: int = 0
    reprocessing_batch: str | None = None

    def __post_init__(self) -> None:
        for field in (
            "parser",
            "event_type",
            "category",
            "protocol",
            "outcome",
            "action",
        ):
            value = getattr(self, field)
            if value is not None and not (
                isinstance(value, str) and value.strip() and value.isprintable()
            ):
                raise ValueError(f"{_option(field)} must contain nonempty text")
        if self.protocol is not None:
            object.__setattr__(self, "protocol", self.protocol.upper())
        if self.has_warnings is not None and type(self.has_warnings) is not bool:
            raise ValueError("has_warnings must be a boolean")
        for field in ("import_id", "collection_session", "reprocessing_batch"):
            value = getattr(self, field)
            if value is not None and not (
                isinstance(value, str)
                and 1 <= len(value) <= 128
                and value.strip()
                and value.isprintable()
            ):
                raise ValueError(f"{field} must contain 1 to 128 printable characters")
        if self.transport is not None and self.transport not in ("udp", "tcp"):
            raise ValueError("transport must be udp or tcp")

        for field in ("source_ip", "destination_ip", "observed_ip"):
            value = getattr(self, field)
            if value is not None:
                try:
                    address = ip_address(value)
                except ValueError as error:
                    raise ValueError(
                        f"{_option(field)} must be a valid IP address"
                    ) from error
                object.__setattr__(self, field, str(address))

        for field, minimum, maximum in _RANGES:
            value = getattr(self, field)
            if value is None and field not in ("limit", "offset"):
                continue
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(
                    f"{_option(field)} must be an integer from {minimum} to {maximum}"
                )

        for field in ("since", "until"):
            value = getattr(self, field)
            if value is not None:
                key = time_key(value)
                if key is None:
                    raise ValueError(
                        f"{_option(field)} requires a timezone-aware ISO timestamp"
                    )
                object.__setattr__(self, field, key)
        if (
            self.since is not None
            and self.until is not None
            and self.since > self.until
        ):
            raise ValueError("--since must be at or before --until")


def _where(
    connection: sqlite3.Connection, query: EventQuery, fast: bool
) -> tuple[str, list[str | int]]:
    conditions = []
    parameters: list[str | int] = []
    for field, key in _EQUALITY_FIELDS:
        value = getattr(query, field)
        if value is not None:
            # Keys come only from the constant allowlist above.
            column = key if fast else f"json_extract(event_json, '$.{key}')"
            conditions.append(f"{column} = ?")
            parameters.append(value)
    if query.has_warnings is not None:
        conditions.append(
            "has_warnings = ?"
            if fast
            else "(coalesce(json_array_length(event_json, '$.validation_warnings'), 0) > 0) = ?"
        )
        parameters.append(int(query.has_warnings))
    for value, table, key in (
        (query.reprocessing_batch, "reprocessing_items", "batch_id"),
        (query.import_id, "event_import_items", "import_id"),
        (query.collection_session, "collection_event_sessions", "session_id"),
    ):
        if value is None:
            continue
        if _has_table(connection, table):
            conditions.append(
                f"event_id IN (SELECT event_id FROM {table} WHERE {key} = ?)"
            )
            parameters.append(value)
        else:
            conditions.append("0")
    if query.observed_ip is not None or query.transport is not None:
        selects = []
        for transport, table in present_provenance_tables(connection):
            if query.transport in (None, transport):
                sql = f"SELECT event_id FROM {table}"
                if query.observed_ip is not None:
                    sql += " WHERE sender_ip = ?"
                    parameters.append(query.observed_ip)
                selects.append(sql)
        conditions.append(
            f"event_id IN ({' UNION ALL '.join(selects)})" if selects else "0"
        )
    for operator, bound in ((">=", query.since), ("<=", query.until)):
        if bound is not None:
            conditions.append(f"{_order_key(fast)} {operator} ?")
            parameters.append(bound)
    return (" WHERE " + " AND ".join(conditions) if conditions else ""), parameters


def _has_table(connection: sqlite3.Connection, table: str) -> bool:
    return (
        connection.execute(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?", (table,)
        ).fetchone()
        is not None
    )


def search_events(path: Path, query: EventQuery) -> Iterator[str]:
    """Yield the original saved JSON for one page of matching events."""
    with closing(connect_read_only(path)) as connection:
        connection.create_function(
            "logbridge_time_key", 1, time_key, deterministic=True
        )
        connection.execute("BEGIN")
        fast = indexed(connection)
        where, parameters = _where(connection, query, fast)
        yield from _select_page(connection, query, where, parameters, fast)


def count_events(path: Path, query: EventQuery) -> int:
    """Count every matching event, independent of the requested page."""
    with closing(connect_read_only(path)) as connection:
        connection.create_function(
            "logbridge_time_key", 1, time_key, deterministic=True
        )
        connection.execute("BEGIN")
        fast = indexed(connection)
        where, parameters = _where(connection, query, fast)
        return _count(connection, where, parameters, fast)


def _order_key(fast: bool) -> str:
    return (
        "time_key"
        if fast
        else "logbridge_time_key(json_extract(event_json, '$.normalized_timestamp'))"
    )


def _select_page(
    connection: sqlite3.Connection,
    query: EventQuery,
    where: str,
    parameters: list[str | int],
    fast: bool,
) -> Iterator[str]:
    # Read the potentially large payload only for rows on this page.
    source = "event_search" if fast else "events"
    payload = (
        "(SELECT event_json FROM events WHERE events.event_id=event_search.event_id)"
        if fast
        else "event_json"
    )
    rows = connection.execute(
        f"SELECT {payload} FROM {source}{where} "
        f"ORDER BY {_order_key(fast)} DESC, event_id ASC LIMIT ? OFFSET ?",
        (*parameters, query.limit, query.offset),
    )
    for (payload,) in rows:
        yield payload


def _count(
    connection: sqlite3.Connection, where: str, parameters: list[str | int], fast: bool
) -> int:
    source = "event_search" if fast else "events"
    return connection.execute(
        f"SELECT COUNT(*) FROM {source}{where}", parameters
    ).fetchone()[0]


def search_page(path: Path, query: EventQuery) -> tuple[list[str], int]:
    """Return a page and its total count from the same read snapshot."""
    with closing(connect_read_only(path)) as connection:
        connection.create_function(
            "logbridge_time_key", 1, time_key, deterministic=True
        )
        connection.execute("BEGIN")
        if not has_events_table(connection):
            return [], 0
        fast = indexed(connection)
        where, parameters = _where(connection, query, fast)
        total = _count(connection, where, parameters, fast)
        return list(_select_page(connection, query, where, parameters, fast)), total
