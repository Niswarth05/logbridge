"""Exercise TCP Syslog collection over actual IPv4 and IPv6 loopback sockets."""

import json
import re
import signal
import socket
import subprocess
import sys
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from queue import Queue
from select import select
from threading import Event
from time import monotonic, sleep

import pytest

from logbridge import tcp_collector
from logbridge.collector import CollectorStats
from logbridge.collector_storage import (
    load_tcp_provenance,
    load_udp_provenance,
    open_tcp_database,
    open_udp_database,
    save_udp_event,
)
from logbridge.parsers.registry import record_parser
from logbridge.storage import connect_read_only, verify_event
from logbridge.tcp_framing import TcpFramer

_WAIT = 10
_LOOPBACK = "127.0.0.1"
_SAMPLE = Path(__file__).resolve().parents[1] / "datasets" / "samples" / "mixed.log"


def _records() -> tuple[bytes, bytes, bytes]:
    lines = _SAMPLE.read_bytes().splitlines()
    return b"<34>" + lines[0], b"<86>" + lines[2], lines[3]


def _counted(payload: bytes) -> bytes:
    return str(len(payload)).encode("ascii") + b" " + payload


def _saved(database: Path) -> list[tuple[str, str, str]]:
    with closing(connect_read_only(database)) as connection:
        return connection.execute(
            "SELECT event_id, event_json, sha256 FROM events ORDER BY rowid"
        ).fetchall()


def _wait_for_events(database: Path, count: int) -> None:
    deadline = monotonic() + _WAIT
    while len(_saved(database)) < count:
        assert monotonic() < deadline, f"Expected {count} committed events"
        sleep(0.01)


def _assert_disconnected(client: socket.socket) -> None:
    try:
        assert client.recv(1) == b""
    except ConnectionResetError:
        # Closing with unread input may reset the connection on some systems.
        pass


@contextmanager
def _running_collector(
    database: Path,
    *,
    host: str = _LOOPBACK,
    parser_name: str = "auto",
    max_message_bytes: int = 8192,
    queue_capacity: int = 256,
    max_connections: int = 16,
    idle_timeout: float = 30.0,
) -> Iterator[tuple[tuple[str, int], Event, Future[CollectorStats]]]:
    stop = Event()
    addresses: Queue[tuple[str, int]] = Queue()
    with ThreadPoolExecutor(max_workers=1) as executor:
        result = executor.submit(
            tcp_collector.collect_tcp,
            database,
            stop.is_set,
            host=host,
            port=0,
            parser_name=parser_name,
            max_message_bytes=max_message_bytes,
            queue_capacity=queue_capacity,
            max_connections=max_connections,
            idle_timeout=idle_timeout,
            on_ready=lambda address, port: addresses.put((address, port)),
        )
        try:
            yield addresses.get(timeout=_WAIT), stop, result
        finally:
            stop.set()


@contextmanager
def _running_cli(
    database: Path,
) -> Iterator[tuple[subprocess.Popen[str], tuple[str, int]]]:
    with subprocess.Popen(
        [
            sys.executable,
            "-m",
            "logbridge",
            "collect",
            "--transport",
            "tcp",
            "--port",
            "0",
            "--db",
            str(database),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            assert process.stderr is not None
            assert select([process.stderr], [], [], _WAIT)[0], (
                "TCP listener did not start"
            )
            line = process.stderr.readline()
            match = re.fullmatch(
                r"logbridge: collecting tcp on 127\.0\.0\.1:(\d+)\n", line
            )
            assert match is not None, line
            yield process, (_LOOPBACK, int(match[1]))
        finally:
            if process.poll() is None:
                process.kill()


def test_framing_survives_every_single_chunk_boundary() -> None:
    ufw, ssh, nginx = _records()
    expected = [nginx, ufw, ssh]
    combined = nginx + b"\r\n" + _counted(ufw) + ssh + b"\n"
    for cut in range(len(combined) + 1):
        framer = TcpFramer(8192)
        assert [*framer.feed(combined[:cut]), *framer.feed(combined[cut:])] == expected
        assert not framer.has_pending


@pytest.mark.parametrize("stop_signal", [signal.SIGINT, signal.SIGTERM])
def test_tcp_cli_collects_fragmented_and_coalesced_frames_until_shutdown(
    tmp_path: Path,
    stop_signal: signal.Signals,
) -> None:
    database = tmp_path / "events.sqlite3"
    ufw, ssh, nginx = _records()
    # A multibyte field makes a character-counting implementation lose framing.
    nginx = nginx.replace(b"LogBridge Test/1.0", "LogBridge Café/1.0".encode()) + b"\n"
    counted = _counted(nginx)
    before = datetime.now(UTC)

    with (
        _running_cli(database) as (process, address),
        socket.create_connection(address, timeout=_WAIT) as client,
    ):
        sender_port = client.getsockname()[1]
        client.sendall(ufw + b"\r")
        sleep(0.02)
        client.sendall(b"\n" + counted[:1])
        _wait_for_events(database, 1)
        client.sendall(counted[1:12])
        sleep(0.02)
        client.sendall(counted[12:] + _counted(b"\xff") + ssh + b"\n")
        _wait_for_events(database, 3)
        process.send_signal(stop_signal)
        stdout, stderr = process.communicate(timeout=_WAIT)
        _assert_disconnected(client)

    assert process.returncode == 0, stderr
    assert stdout == ""
    assert "received=4 accepted=3 rejected=1 dropped=0" in stderr
    with closing(connect_read_only(database)) as connection:
        status, ended_at = connection.execute(
            "SELECT status, ended_at FROM collector_sessions"
        ).fetchone()
        assert status == "stopped" and ended_at
    saved = _saved(database)
    events = [json.loads(serialized) for _, serialized, _ in saved]
    assert [event["parser_id"] for event in events] == ["ufw", "nginx", "ssh"]
    assert events[0]["source_ip"] == "192.0.2.10"
    assert events[0]["source_port"] == 51514
    assert events[1]["http_status"] == 403
    assert events[2]["normalized_timestamp"] is None

    for original, event, (event_id, serialized, digest) in zip(
        (ufw, nginx, ssh), events, saved, strict=True
    ):
        assert event["raw_log"].encode() == original
        assert "sender_ip" not in event and "received_at" not in event
        assert digest == sha256(serialized.encode()).hexdigest()
        assert verify_event(database, event_id) == "verified"
        provenance = load_tcp_provenance(database, event_id)
        assert provenance is not None
        assert provenance.payload == original
        assert provenance.transport == "tcp"
        assert provenance.sender_ip == _LOOPBACK
        assert provenance.sender_port == sender_port
        assert before <= provenance.received_at <= datetime.now(UTC)
        assert provenance.received_at.utcoffset() == UTC.utcoffset(None)


def test_tcp_idle_partial_client_does_not_block_a_concurrent_client(
    tmp_path: Path,
) -> None:
    database = tmp_path / "events.sqlite3"
    ufw, _, nginx = _records()
    with _running_collector(database, idle_timeout=1.5) as (address, stop, result):
        with (
            socket.create_connection(address, timeout=_WAIT) as slow,
            socket.create_connection(address, timeout=_WAIT) as fast,
        ):
            slow.sendall(_counted(ufw)[:-1])
            fast.sendall(nginx + b"\n")
            _wait_for_events(database, 1)
            assert not select([slow], [], [], 0)[0], (
                "The idle client expired before the active client committed"
            )
            _assert_disconnected(slow)
        stop.set()
        stats = result.result(timeout=_WAIT)

    assert stats == CollectorStats(received=2, accepted=1, rejected=1, dropped=0)
    [(_, event, _)] = _saved(database)
    assert json.loads(event)["parser_id"] == "nginx"


def test_tcp_connection_limit_defers_a_second_client_until_a_slot_opens(
    tmp_path: Path,
) -> None:
    database = tmp_path / "events.sqlite3"
    ufw, ssh, _ = _records()
    with _running_collector(database, max_connections=1) as (address, stop, result):
        with (
            socket.create_connection(address, timeout=_WAIT) as first,
            socket.create_connection(address, timeout=_WAIT) as waiting,
        ):
            first.sendall(ufw + b"\n")
            _wait_for_events(database, 1)
            waiting.sendall(_counted(ssh))
            deadline = monotonic() + 0.2
            while monotonic() < deadline:
                assert len(_saved(database)) == 1
                sleep(0.01)
            first.shutdown(socket.SHUT_WR)
            _wait_for_events(database, 2)
        stop.set()
        stats = result.result(timeout=_WAIT)

    assert stats == CollectorStats(received=2, accepted=2, rejected=0, dropped=0)


def test_tcp_rejects_bad_framing_and_keeps_listening(tmp_path: Path) -> None:
    database = tmp_path / "events.sqlite3"
    _, _, nginx = _records()
    limit = len(nginx)
    bad_frames = (
        b"0 ",
        b"01 x",
        f"{limit + 1} ".encode(),
        nginx + b"x\n",
    )

    with _running_collector(database, max_message_bytes=limit) as (
        address,
        stop,
        result,
    ):
        for bad_frame in bad_frames:
            with socket.create_connection(address, timeout=_WAIT) as client:
                client.sendall(bad_frame)
                _assert_disconnected(client)
        for partial_frame in (nginx, _counted(nginx)[:-1]):
            with socket.create_connection(address, timeout=_WAIT) as client:
                client.sendall(partial_frame)
                client.shutdown(socket.SHUT_WR)
                _assert_disconnected(client)
        with socket.create_connection(address, timeout=_WAIT) as client:
            client.sendall(nginx + b"\r\n" + _counted(nginx))
            _wait_for_events(database, 2)
        stop.set()
        stats = result.result(timeout=_WAIT)

    assert stats == CollectorStats(received=8, accepted=2, rejected=6, dropped=0)
    assert all(
        json.loads(item[1])["raw_log"].encode() == nginx for item in _saved(database)
    )


def test_tcp_ipv6_records_the_observed_peer_and_honors_explicit_parser(
    tmp_path: Path,
) -> None:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::1", 0))
    except OSError as error:
        pytest.skip(f"IPv6 loopback unavailable: {error.strerror}")

    database = tmp_path / "ipv6.sqlite3"
    _, ssh, nginx = _records()
    with _running_collector(database, host="::1", parser_name="ssh") as (
        address,
        stop,
        result,
    ):
        with socket.create_connection(address, timeout=_WAIT) as client:
            sender_port = client.getsockname()[1]
            client.sendall(_counted(nginx) + _counted(ssh))
            _wait_for_events(database, 1)
        stop.set()
        stats = result.result(timeout=_WAIT)

    assert stats == CollectorStats(received=2, accepted=1, rejected=1, dropped=0)
    [(event_id, json_text, _)] = _saved(database)
    assert json.loads(json_text)["source_ip"] == "198.51.100.20"
    provenance = load_tcp_provenance(database, event_id)
    assert provenance is not None
    assert provenance.sender_ip == "::1"
    assert provenance.sender_port == sender_port
    assert provenance.payload == ssh


def test_tcp_full_queue_preserves_messages_while_the_writer_catches_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "events.sqlite3"
    writer_entered = Event()
    resume_writes = Event()
    persist = tcp_collector.save_tcp_event

    def defer_first_write(*args, **kwargs) -> None:
        writer_entered.set()
        assert resume_writes.wait(timeout=_WAIT), "Writer release timed out"
        persist(*args, **kwargs)

    monkeypatch.setattr(tcp_collector, "save_tcp_event", defer_first_write)
    ufw, ssh, nginx = _records()
    messages = (ufw, ssh, nginx, nginx, ssh)

    with _running_collector(database, queue_capacity=1) as (address, stop, result):
        with socket.create_connection(address, timeout=_WAIT) as client:
            try:
                client.sendall(b"".join(map(_counted, messages)))
                assert writer_entered.wait(timeout=_WAIT)
                assert _saved(database) == []
            finally:
                resume_writes.set()

            _wait_for_events(database, len(messages))
        stop.set()
        stats = result.result(timeout=_WAIT)

    assert stats == CollectorStats(received=5, accepted=5, rejected=0, dropped=0)
    assert [
        json.loads(item[1])["raw_log"].encode() for item in _saved(database)
    ] == list(messages)


def test_tcp_database_failure_stops_collection_and_preserves_udp_history(
    tmp_path: Path,
) -> None:
    database = tmp_path / "events.sqlite3"
    ufw, _, nginx = _records()
    history = record_parser("ufw")(ufw.decode())
    with open_udp_database(database) as connection:
        save_udp_event(
            connection,
            history,
            payload=ufw,
            sender_ip=_LOOPBACK,
            sender_port=5151,
            received_at=datetime.now(UTC),
        )
    old_events = _saved(database)
    old_provenance = load_udp_provenance(database, str(history.event_id))
    assert old_provenance is not None

    with open_tcp_database(database) as connection, connection:
        connection.execute(
            """
            CREATE TRIGGER fail_tcp_provenance BEFORE INSERT ON tcp_event_provenance
            BEGIN
                SELECT RAISE(ABORT, 'synthetic TCP provenance failure');
            END
            """
        )

    with (
        _running_cli(database) as (process, address),
        socket.create_connection(address, timeout=_WAIT) as client,
    ):
        client.sendall(_counted(nginx))
        stdout, stderr = process.communicate(timeout=_WAIT)
        _assert_disconnected(client)

    assert process.returncode == 1
    assert stdout == ""
    assert "database error" in stderr
    assert "received=1 accepted=0 rejected=0 dropped=1" in stderr
    assert _saved(database) == old_events
    assert load_tcp_provenance(database, str(history.event_id)) is None
    assert load_udp_provenance(database, str(history.event_id)) == old_provenance
    assert verify_event(database, str(history.event_id)) == "verified"
