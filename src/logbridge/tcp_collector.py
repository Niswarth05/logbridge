"""Concurrent bounded TCP input for the Syslog collector."""

import socket
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from functools import partial
from math import isfinite
from pathlib import Path
from threading import BoundedSemaphore
from threading import Event as ThreadEvent
from time import monotonic

from logbridge.batching import DEFAULT_BATCH_SIZE, DEFAULT_FLUSH_MS
from logbridge.collector import (
    _POLL_SECONDS,
    DEFAULT_HOST,
    DEFAULT_MAX_MESSAGE_BYTES,
    DEFAULT_PORT,
    DEFAULT_QUEUE_CAPACITY,
    CollectorStats,
    _CollectorConfig,
    _Inbox,
    _Message,
    _run_collection,
)
from logbridge.collector_storage import open_tcp_database, save_tcp_event
from logbridge.parsers.registry import PARSERS, ParserRegistry
from logbridge.tcp_framing import FramingError, TcpFramer
from logbridge.unknown_storage import RetentionPolicy

DEFAULT_MAX_CONNECTIONS = 16
DEFAULT_IDLE_TIMEOUT = 30.0
_READ_BYTES = 4096


def _read_client(
    client: socket.socket,
    peer: tuple[str, int] | tuple[str, int, int, int],
    inbox: _Inbox,
    should_stop: Callable[[], bool],
    max_message_bytes: int,
    idle_timeout: float,
) -> None:
    framer = TcpFramer(max_message_bytes)
    client.settimeout(min(_POLL_SECONDS, idle_timeout))
    deadline = monotonic() + idle_timeout
    while not should_stop():
        try:
            chunk = client.recv(_READ_BYTES)
        except TimeoutError:
            if monotonic() >= deadline:
                break
            continue
        except OSError:
            # A broken connection affects only this client's framing state.
            break
        if not chunk:
            break
        received_at = datetime.now(UTC)
        try:
            for payload in framer.feed(chunk):
                message = _Message(payload, peer[0], peer[1], received_at)
                if not inbox.offer(message, backpressure=True):
                    return
        except FramingError:
            inbox.reject("invalid_frame")
            return
        # Time spent waiting on the writer does not count against the client.
        deadline = monotonic() + idle_timeout
    if framer.has_pending and not inbox.aborted.is_set():
        inbox.reject("incomplete_frame")


def _receive_tcp(
    listener: socket.socket,
    inbox: _Inbox,
    should_stop: Callable[[], bool],
    *,
    max_message_bytes: int,
    max_connections: int,
    idle_timeout: float,
) -> None:
    slots = BoundedSemaphore(max_connections)
    closing = ThreadEvent()
    client_error: Exception | None = None

    def stopped() -> bool:
        return closing.is_set() or should_stop()

    def read(
        client: socket.socket, peer: tuple[str, int] | tuple[str, int, int, int]
    ) -> None:
        nonlocal client_error
        try:
            with client:
                _read_client(
                    client, peer, inbox, stopped, max_message_bytes, idle_timeout
                )
        except Exception as error:
            client_error = error
            closing.set()
        finally:
            inbox.adjust_connections(-1)
            slots.release()

    with ThreadPoolExecutor(
        max_workers=max_connections, thread_name_prefix="logbridge-tcp"
    ) as pool:
        try:
            while not stopped():
                if not slots.acquire(timeout=_POLL_SECONDS):
                    continue
                try:
                    if stopped():
                        slots.release()
                        break
                    client, peer = listener.accept()
                except (TimeoutError, ConnectionAbortedError):
                    slots.release()
                    continue
                except OSError:
                    slots.release()
                    raise
                inbox.adjust_connections(1)
                try:
                    pool.submit(read, client, peer)
                except RuntimeError:
                    client.close()
                    inbox.adjust_connections(-1)
                    slots.release()
                    raise
        finally:
            closing.set()
    if client_error is not None:
        raise client_error


def collect_tcp(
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
    max_connections: int = DEFAULT_MAX_CONNECTIONS,
    idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
    on_ready: Callable[[str, int], None] | None = None,
) -> CollectorStats:
    """Collect framed TCP messages until shutdown or a fatal failure.

    The stop callback can be called by several threads. On graceful shutdown
    readers finish their current chunk and the writer drains complete messages.
    """
    if type(max_connections) is not int or max_connections < 1:
        raise ValueError("connection limit must be a positive integer")
    if not isfinite(idle_timeout) or idle_timeout <= 0:
        raise ValueError("idle timeout must be finite and positive")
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
        transport="tcp",
        receive=partial(
            _receive_tcp,
            max_message_bytes=max_message_bytes,
            max_connections=max_connections,
            idle_timeout=idle_timeout,
        ),
        open_database=open_tcp_database,
        save_event=save_tcp_event,
        registry=registry,
        backlog=max_connections,
    )
