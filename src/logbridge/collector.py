"""Receive and store Syslog messages through a shared parser and writer."""

import re
import socket
import sqlite3
from collections import Counter
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager, suppress
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from functools import partial
from ipaddress import ip_address
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event as ThreadEvent
from threading import Lock, Thread
from typing import Literal, Protocol

from logbridge.batching import (
    DEFAULT_BATCH_SIZE,
    DEFAULT_FLUSH_MS,
    BatchWriter,
    validate_window,
)
from logbridge.collection_monitor import CollectionSession, CollectorStats
from logbridge.collector_storage import open_udp_database, save_udp_event
from logbridge.event import Event
from logbridge.parsers import ParseError
from logbridge.parsers.registry import (
    PARSERS,
    ParserRegistry,
    UnrecognizedFormat,
    record_parser,
)
from logbridge.registry_runtime import snapshot
from logbridge.registry_state import RegistryError
from logbridge.unknown_storage import RetentionPolicy, UnknownStore

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 1514
DEFAULT_MAX_MESSAGE_BYTES = 8192
DEFAULT_QUEUE_CAPACITY = 256
_POLL_SECONDS = 0.1
_UDP_BUFFER_BYTES = 65536
_PRIORITY = re.compile(r"<([0-9]{1,3})>")
_CONTROLS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")


class CollectorError(RuntimeError):
    """Fatal collection failure with the counters available at shutdown."""

    def __init__(self, message: str, stats: CollectorStats) -> None:
        super().__init__(message)
        self.stats = stats


@dataclass(frozen=True, slots=True)
class _Message:
    payload: bytes
    sender_ip: str
    sender_port: int
    received_at: datetime


@dataclass(frozen=True, slots=True)
class _CollectorConfig:
    host: str
    port: int
    parser_name: str
    max_message_bytes: int
    queue_capacity: int
    retention: RetentionPolicy | None
    batch_size: int
    flush_ms: int


class _Inbox:
    """Bound the handoff and count messages independently of SQLite outcomes."""

    def __init__(self, capacity: int, stats: CollectorStats) -> None:
        self.queue: Queue[_Message] = Queue(maxsize=capacity)
        self.aborted = ThreadEvent()
        self._lock = Lock()
        self._stats = stats
        self._active_connections = 0
        self._diagnostics: Counter[str] = Counter()

    def reject(self, code: str, *, already_counted: bool = False) -> None:
        with self._lock:
            if not already_counted:
                self._stats.received += 1
            self._stats.rejected += 1
            self._diagnostics[code] += 1

    def accepted(self, count: int) -> None:
        with self._lock:
            self._stats.accepted += count

    def failed(self, count: int) -> None:
        with self._lock:
            self._stats.failed_persistence += count

    def checkpoint(self, db: sqlite3.Connection, session_id: str, count: int) -> None:
        """Publish committed counts with the events, including across a crash."""
        with self._lock:
            stats = replace(self._stats)
        updated = db.execute(
            """UPDATE collector_sessions SET received=?,accepted=?,rejected=?,dropped=?,
                   queue_dropped=? WHERE session_id=?""",
            (
                stats.received,
                stats.accepted + count,
                stats.rejected,
                stats.dropped,
                stats.queue_dropped,
                session_id,
            ),
        )

        if updated.rowcount != 1:
            raise sqlite3.IntegrityError("missing collector checkpoint")

    def adjust_connections(self, change: int) -> None:
        with self._lock:
            self._active_connections += change

    def offer(self, message: _Message, *, backpressure: bool = False) -> bool:
        with self._lock:
            self._stats.received += 1
        if backpressure:
            while not self.aborted.is_set():
                try:
                    self.queue.put(message, timeout=_POLL_SECONDS)
                except Full:
                    continue
                return True
            return False

        try:
            self.queue.put_nowait(message)
        except Full:
            with self._lock:
                self._stats.dropped += 1
                self._stats.queue_dropped += 1
                self._diagnostics["queue_full"] += 1
            return False
        return True

    def flush(
        self,
        session: CollectionSession,
        *,
        finished: bool = False,
        failure_code: str | None = None,
    ) -> None:
        with self._lock:
            if finished:
                # Uncommitted work remaining after a fatal failure was dropped.
                self._stats.dropped = (
                    self._stats.received - self._stats.accepted - self._stats.rejected
                )
            stats = replace(self._stats)
            active_connections = self._active_connections
            diagnostics = self._diagnostics.copy()
        if failure_code is not None:
            diagnostics[failure_code] += 1
        session.record(
            stats,
            active_connections,
            diagnostics,
            status="failed" if failure_code else "stopped" if finished else "running",
            failure_code=failure_code,
        )
        with self._lock:
            self._diagnostics -= diagnostics


class _SaveEvent(Protocol):
    def __call__(
        self,
        connection: sqlite3.Connection,
        event: Event,
        *,
        payload: bytes,
        sender_ip: str,
        sender_port: int,
        received_at: datetime,
        session_id: str | None = None,
        in_batch: bool = False,
    ) -> None: ...


_Receive = Callable[[socket.socket, _Inbox, Callable[[], bool]], None]


class _MessageError(ParseError):
    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


def parse_message(payload: bytes, parse_record: Callable[[str], Event]) -> Event:
    """Parse a transport payload while preserving the original Syslog envelope."""
    try:
        raw = payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise _MessageError("Message is not UTF-8.", "invalid_utf8") from error
    if not raw.strip() or _CONTROLS.search(raw.removesuffix("\n").removesuffix("\r")):
        raise _MessageError("Expected a single text record.", "invalid_message")
    if not raw.startswith("<"):
        return parse_record(raw)

    priority = _PRIORITY.match(raw)
    if priority is None or int(priority[1]) > 191:
        raise _MessageError("Invalid Syslog priority.", "invalid_priority")
    body = raw[priority.end() :]
    # Existing source parsers already recognize some versioned Syslog prefixes.
    parse_input = raw if body.startswith("1 ") else body
    event = parse_record(parse_input)
    return event if parse_input == raw else replace(event, raw_log=raw)


class _LiveSelection:
    """Swap complete selections on the writer thread. Never parse through a failed refresh."""

    def __init__(
        self,
        db: sqlite3.Connection,
        base: ParserRegistry,
        name: str,
        session: CollectionSession,
    ):
        self.db = db
        self.base = dict(base)
        self.name = name
        self.session = session
        self.parse: Callable[[str], Event] | None = None
        self.data_version = None
        self.refresh(initial=True)

    def refresh(self, *, initial: bool = False) -> None:
        try:
            # Other connections change data_version. This writer's own event writes do not.
            version = self.db.execute("PRAGMA data_version").fetchone()[0]
            if version == self.data_version and self.parse is not None:
                return
            with self.db:
                self.db.execute("BEGIN")
                current = snapshot(self.db, self.base)
            if self.name != "auto" and self.name not in current.parsers:
                raise RegistryError(
                    "inactive_parser", "Select an active parser or auto."
                )
            self.parse = record_parser(self.name, current.parsers)
            self.session.registry_revision = current.revision
            self.session.registry_error = None
            self.data_version = version
        except (RegistryError, sqlite3.Error) as error:
            self.parse = None
            self.session.registry_error = (
                error.code
                if isinstance(error, RegistryError)
                else "registry_unavailable"
            )
            if initial:
                raise

    def __call__(self, raw: str) -> Event:
        if self.parse is None:
            raise _MessageError("Registry unavailable.", "registry_unavailable")
        return self.parse(raw)


def _process_messages(
    receive: Callable[[_Inbox, Callable[[], bool]], None],
    database: sqlite3.Connection,
    parse_record: _LiveSelection,
    save_event: _SaveEvent,
    should_stop: Callable[[], bool],
    inbox: _Inbox,
    session: CollectionSession,
    stats: CollectorStats,
    transport: str,
    unknowns: UnknownStore | None,
    config: _CollectorConfig,
) -> None:
    finished = ThreadEvent()
    receive_error: Exception | None = None

    def run_receiver() -> None:
        nonlocal receive_error
        try:
            receive(inbox, lambda: inbox.aborted.is_set() or should_stop())
        except Exception as error:
            receive_error = error
        finally:
            finished.set()

    def persist(
        db: sqlite3.Connection, items: Sequence[tuple[Event, _Message]]
    ) -> None:
        for event, message in items:
            save_event(
                db,
                event,
                payload=message.payload,
                sender_ip=message.sender_ip,
                sender_port=message.sender_port,
                received_at=message.received_at,
                session_id=session.session_id,
                in_batch=True,
            )
        inbox.checkpoint(db, session.session_id, len(items))

    batch = BatchWriter(database, persist, config.batch_size, config.flush_ms)

    def flush() -> None:
        if batch:
            try:
                committed = batch.flush()
            except sqlite3.Error:
                inbox.failed(len(batch))
                raise
            inbox.accepted(len(committed))

    receiver = Thread(target=run_receiver, name=f"logbridge-{transport}-receiver")
    receiver.start()
    try:
        while True:
            if session.heartbeat_due():
                flush()
                parse_record.refresh()
                inbox.flush(session)
            timeout = batch.wait(_POLL_SECONDS)
            if timeout == 0:
                flush()
                continue
            try:
                message = inbox.queue.get(timeout=timeout)
            except Empty:
                flush()
                if finished.is_set() and inbox.queue.empty():
                    break
                continue
            try:
                event = parse_message(message.payload, parse_record)
            except ParseError as error:
                code = (
                    error.code
                    if isinstance(error, _MessageError)
                    else "parser_rejected"
                )
                inbox.reject(code, already_counted=True)
                if isinstance(error, UnrecognizedFormat) and unknowns is not None:
                    # Retention owns its own transaction. Finish earlier events first.
                    flush()
                    unknowns.retain(
                        message.payload,
                        received_at=message.received_at,
                        source_type="collector",
                        sender_ip=message.sender_ip,
                        sender_port=message.sender_port,
                        transport=transport,
                        session_id=session.session_id,
                    )
                continue
            batch.append((event, message))
    finally:
        inbox.aborted.set()
        receiver.join()
    if receive_error is not None:
        raise CollectorError(
            f"{transport.upper()} receive failed.", stats
        ) from receive_error


def _receive_udp(
    listener: socket.socket,
    inbox: _Inbox,
    should_stop: Callable[[], bool],
    *,
    max_message_bytes: int,
) -> None:
    while not should_stop():
        try:
            payload, peer = listener.recvfrom(_UDP_BUFFER_BYTES)
        except TimeoutError:
            continue
        if len(payload) > max_message_bytes:
            inbox.reject("oversized_datagram")
            continue
        inbox.offer(_Message(payload, peer[0], peer[1], datetime.now(UTC)))


def _run_collection(
    database: Path,
    config: _CollectorConfig,
    should_stop: Callable[[], bool],
    on_ready: Callable[[str, int], None] | None,
    *,
    transport: Literal["udp", "tcp"],
    receive: _Receive,
    open_database: Callable[[Path], AbstractContextManager[sqlite3.Connection]],
    save_event: _SaveEvent,
    registry: ParserRegistry,
    backlog: int = 0,
) -> CollectorStats:
    validate_window(config.batch_size, config.flush_ms)
    address = ip_address(config.host)
    if type(config.port) is not int or not 0 <= config.port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    if config.retention is not None and config.parser_name != "auto":
        raise ValueError("unknown retention requires automatic parser selection")
    if (
        type(config.max_message_bytes) is not int
        or not 1 <= config.max_message_bytes <= 65535
    ):
        raise ValueError("maximum message length must be between 1 and 65535 bytes")
    if type(config.queue_capacity) is not int or config.queue_capacity < 1:
        raise ValueError("queue capacity must be a positive integer")

    stats = CollectorStats()
    inbox = _Inbox(config.queue_capacity, stats)
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    socket_type = socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM
    try:
        with open_database(database) as connection:
            session = None
            try:
                unknowns = (
                    UnknownStore(connection, config.retention)
                    if config.retention is not None
                    else None
                )
                with socket.socket(family, socket_type) as listener:
                    if family == socket.AF_INET6:
                        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    if transport == "tcp":
                        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    listener.bind((str(address), config.port))
                    listener.settimeout(_POLL_SECONDS)
                    if transport == "tcp":
                        listener.listen(backlog)
                    bound = listener.getsockname()
                    session = CollectionSession(
                        connection, transport, bound[0], bound[1]
                    )
                    parse_record = _LiveSelection(
                        connection, registry, config.parser_name, session
                    )
                    inbox.flush(session)
                    if on_ready is not None:
                        on_ready(bound[0], bound[1])
                    _process_messages(
                        partial(receive, listener),
                        connection,
                        parse_record,
                        save_event,
                        should_stop,
                        inbox,
                        session,
                        stats,
                        transport,
                        unknowns,
                        config,
                    )
                inbox.flush(session, finished=True)
            except BaseException as error:
                if isinstance(error, sqlite3.Error):
                    failure_code = "database_error"
                elif isinstance(error, OSError):
                    failure_code = "listener_error"
                elif isinstance(error, CollectorError):
                    failure_code = "receive_error"
                else:
                    failure_code = "collector_error"
                with suppress(sqlite3.Error):
                    if session is None:
                        CollectionSession(
                            connection,
                            transport,
                            str(address),
                            config.port,
                            failure_code=failure_code,
                        )
                    else:
                        inbox.flush(session, finished=True, failure_code=failure_code)
                raise
    except sqlite3.Error as error:
        diagnostic = getattr(error, "sqlite_errorname", type(error).__name__)
        raise CollectorError(f"database error ({diagnostic})", stats) from error
    except OSError as error:
        detail = error.strerror or type(error).__name__
        raise CollectorError(
            f"{transport.upper()} listener error ({detail})", stats
        ) from error
    return stats


def collect_udp(
    database: Path,
    should_stop: Callable[[], bool],
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    parser_name: str = "auto",
    registry: ParserRegistry = PARSERS,
    retention: RetentionPolicy | None = None,
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
    queue_capacity: int = DEFAULT_QUEUE_CAPACITY,
    batch_size: int = DEFAULT_BATCH_SIZE,
    flush_ms: int = DEFAULT_FLUSH_MS,
    on_ready: Callable[[str, int], None] | None = None,
) -> CollectorStats:
    """Store one supported log per UDP datagram until stopping or a fatal failure.

    The stop callback runs on the receiving thread. Shutdown drains the user-space
    queue, and a database error stops receiving and reports uncommitted work.
    """
    config = _CollectorConfig(
        host,
        port,
        parser_name,
        max_message_bytes,
        queue_capacity,
        retention,
        batch_size,
        flush_ms,
    )
    return _run_collection(
        database,
        config,
        should_stop,
        on_ready,
        transport="udp",
        receive=partial(_receive_udp, max_message_bytes=max_message_bytes),
        open_database=open_udp_database,
        save_event=save_udp_event,
        registry=registry,
    )
