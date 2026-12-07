"""Read-only filtering of the saved event JSON, independent of the CLI."""

import re
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path

from logbridge.normalization import normalize_iso_timestamp
from logbridge.storage import connect_read_only

_EQUALITY_FIELDS = (
    ("parser", "parser_id"),
    ("source_ip", "source_ip"),
    ("destination_ip", "destination_ip"),
    ("source_port", "source_port"),
    ("destination_port", "destination_port"),
    ("event_type", "event_type"),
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
_ISO_INSTANT = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}"
    r"(?::[0-9]{2}(?:\.[0-9]{1,6})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})"
)
_TIME_SQL = "logbridge_time_key(json_extract(event_json, '$.normalized_timestamp'))"


def _time_key(value: object) -> str | None:
    if not isinstance(value, str) or not _ISO_INSTANT.fullmatch(value):
        return None
    timestamp, _ = normalize_iso_timestamp(value)
    return timestamp.isoformat(timespec="microseconds") if timestamp else None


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
    protocol: str | None = None
    outcome: str | None = None
    http_status: int | None = None
    action: str | None = None
    since: str | None = None
    until: str | None = None
    limit: int = 100
    offset: int = 0

    def __post_init__(self) -> None:
        for field in ("parser", "event_type", "protocol", "outcome", "action"):
            value = getattr(self, field)
            if value is not None and not (
                isinstance(value, str) and value.strip() and value.isprintable()
            ):
                raise ValueError(f"{_option(field)} must contain nonempty text")
        if self.protocol is not None:
            object.__setattr__(self, "protocol", self.protocol.upper())

        for field in ("source_ip", "destination_ip"):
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
                key = _time_key(value)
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


def _where(query: EventQuery) -> tuple[str, list[str | int]]:
    conditions = []
    parameters: list[str | int] = []
    for field, key in _EQUALITY_FIELDS:
        value = getattr(query, field)
        if value is not None:
            conditions.append("json_extract(event_json, ?) = ?")
            parameters.extend((f"$.{key}", value))
    for operator, bound in ((">=", query.since), ("<=", query.until)):
        if bound is not None:
            conditions.append(f"{_TIME_SQL} {operator} ?")
            parameters.append(bound)
    return (" WHERE " + " AND ".join(conditions) if conditions else ""), parameters


def search_events(path: Path, query: EventQuery) -> Iterator[str]:
    """Yield the original saved JSON for one page of matching events."""
    where, parameters = _where(query)
    with closing(connect_read_only(path)) as connection:
        connection.create_function(
            "logbridge_time_key", 1, _time_key, deterministic=True
        )
        rows = connection.execute(
            f"SELECT event_json FROM events{where} "
            f"ORDER BY {_TIME_SQL} DESC, event_id ASC LIMIT ? OFFSET ?",
            (*parameters, query.limit, query.offset),
        )
        for (payload,) in rows:
            yield payload


def count_events(path: Path, query: EventQuery) -> int:
    """Count every matching event, independent of the requested page."""
    where, parameters = _where(query)
    with closing(connect_read_only(path)) as connection:
        connection.create_function(
            "logbridge_time_key", 1, _time_key, deterministic=True
        )
        return connection.execute(
            f"SELECT COUNT(*) FROM events{where}", parameters
        ).fetchone()[0]
