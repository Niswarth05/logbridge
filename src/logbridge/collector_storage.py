"""SQLite persistence for collected messages and their normalized events."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import AbstractContextManager, closing, contextmanager, nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, TypeVar

from logbridge.collection_monitor import initialize_monitor_tables
from logbridge.event import Event
from logbridge.storage import (
    connect_read_only,
    connect_writer,
    initialize_event_table,
    insert_events,
)

_Transport = Literal["udp", "tcp"]
_TABLE_NAMES = {"udp": "udp_event_provenance", "tcp": "tcp_event_provenance"}
_CREATE_PROVENANCE = """
CREATE TABLE IF NOT EXISTS {table} (
    event_id TEXT NOT NULL PRIMARY KEY REFERENCES events (event_id),
    payload BLOB NOT NULL CHECK (typeof(payload) = 'blob'),
    sender_ip TEXT NOT NULL,
    sender_port INTEGER NOT NULL CHECK (sender_port BETWEEN 0 AND 65535),
    received_at TEXT NOT NULL,
    transport TEXT NOT NULL CHECK (transport = '{transport}')
)
"""


@dataclass(frozen=True, slots=True)
class _ReceivedMessage:
    event_id: str
    payload: bytes
    sender_ip: str
    sender_port: int
    received_at: datetime


@dataclass(frozen=True, slots=True)
class UdpProvenance(_ReceivedMessage):
    """The original datagram and the local receiver's transport observations."""

    transport: Literal["udp"] = "udp"


@dataclass(frozen=True, slots=True)
class TcpProvenance(_ReceivedMessage):
    """The original message bytes and the local receiver's transport observations."""

    transport: Literal["tcp"] = "tcp"


_Provenance = TypeVar("_Provenance", bound=_ReceivedMessage)


@contextmanager
def _open_database(path: Path, transport: _Transport) -> Iterator[sqlite3.Connection]:
    with closing(connect_writer(path)) as connection:
        connection.execute("PRAGMA foreign_keys = ON")
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            initialize_event_table(connection)
            table = _TABLE_NAMES[transport]
            connection.execute(
                _CREATE_PROVENANCE.format(table=table, transport=transport)
            )
            connection.execute(
                f"CREATE INDEX IF NOT EXISTS {table}_by_peer "
                f"ON {table} (sender_ip, received_at)"
            )
            connection.execute(
                f"CREATE INDEX IF NOT EXISTS {table}_by_reception "
                f"ON {table} (received_at)"
            )
            initialize_monitor_tables(connection)
        yield connection


def open_udp_database(path: Path) -> AbstractContextManager[sqlite3.Connection]:
    """Initialize event and UDP provenance tables and open a collector connection."""
    return _open_database(path, "udp")


def open_tcp_database(path: Path) -> AbstractContextManager[sqlite3.Connection]:
    """Initialize event and TCP provenance tables and open a collector connection."""
    return _open_database(path, "tcp")


def _save_event(
    connection: sqlite3.Connection,
    event: Event,
    *,
    transport: _Transport,
    payload: bytes,
    sender_ip: str,
    sender_port: int,
    received_at: datetime,
    session_id: str | None,
    in_batch: bool,
) -> None:
    if received_at.utcoffset() is None:
        raise ValueError(
            f"{transport.upper()} reception timestamp must be timezone-aware"
        )
    event_id = str(event.event_id)
    event_json = json.dumps(event.to_dict())
    if in_batch and not connection.in_transaction:
        raise RuntimeError("collector batch needs an active transaction")
    with nullcontext() if in_batch else connection:
        insert_events(connection, ((event_id, event_json),))
        saved = connection.execute(
            f"""INSERT INTO {_TABLE_NAMES[transport]}
               (event_id, payload, sender_ip, sender_port, received_at, transport)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                event_id,
                payload,
                sender_ip,
                sender_port,
                received_at.astimezone(UTC).isoformat(),
                transport,
            ),
        )
        if saved.rowcount != 1:
            raise sqlite3.IntegrityError("missing transport provenance")
        if session_id is not None:
            linked = connection.execute(
                """INSERT INTO collection_event_sessions (event_id, session_id)
                    VALUES (?, ?)""",
                (event_id, session_id),
            )
            if linked.rowcount != 1:
                raise sqlite3.IntegrityError("missing session link")


def save_udp_event(
    connection: sqlite3.Connection,
    event: Event,
    *,
    payload: bytes,
    sender_ip: str,
    sender_port: int,
    received_at: datetime,
    session_id: str | None = None,
    in_batch: bool = False,
) -> None:
    """Save a datagram atomically, joining an explicit batch when requested."""
    _save_event(
        connection,
        event,
        transport="udp",
        payload=payload,
        sender_ip=sender_ip,
        sender_port=sender_port,
        received_at=received_at,
        session_id=session_id,
        in_batch=in_batch,
    )


def save_tcp_event(
    connection: sqlite3.Connection,
    event: Event,
    *,
    payload: bytes,
    sender_ip: str,
    sender_port: int,
    received_at: datetime,
    session_id: str | None = None,
    in_batch: bool = False,
) -> None:
    """Save a TCP message atomically, joining an explicit batch when requested."""
    _save_event(
        connection,
        event,
        transport="tcp",
        payload=payload,
        sender_ip=sender_ip,
        sender_port=sender_port,
        received_at=received_at,
        session_id=session_id,
        in_batch=in_batch,
    )


def _load_provenance(
    path: Path, event_id: str, transport: _Transport, result_type: type[_Provenance]
) -> _Provenance | None:
    table = _TABLE_NAMES[transport]
    with closing(connect_read_only(path)) as connection:
        if (
            connection.execute(
                "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?",
                (table,),
            ).fetchone()
            is None
        ):
            return None
        row = connection.execute(
            f"""SELECT payload, sender_ip, sender_port, received_at
                FROM {table} WHERE event_id = ?""",
            (event_id,),
        ).fetchone()
    if row is None:
        return None
    payload, sender_ip, sender_port, received_at = row
    return result_type(
        event_id,
        payload,
        sender_ip,
        sender_port,
        datetime.fromisoformat(received_at),
    )


def load_udp_provenance(path: Path, event_id: str) -> UdpProvenance | None:
    """Look up UDP provenance read-only, returning None for non-UDP events."""
    return _load_provenance(path, event_id, "udp", UdpProvenance)


def load_tcp_provenance(path: Path, event_id: str) -> TcpProvenance | None:
    """Look up TCP provenance read-only, returning None for non-TCP events."""
    return _load_provenance(path, event_id, "tcp", TcpProvenance)
