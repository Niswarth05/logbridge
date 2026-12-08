"""Verify live UDP collection using synthetic datagrams on loopback."""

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

from logbridge import collector
from logbridge.collector import CollectorStats, collect_udp
from logbridge.collector_storage import load_udp_provenance, open_udp_database
from logbridge.storage import connect_read_only, insert_event

_SAMPLES = Path(__file__).resolve().parents[1] / "datasets" / "samples"
_LOOPBACK = "127.0.0.1"
_WAIT = 10


def _records() -> tuple[bytes, bytes, bytes]:
    lines = (_SAMPLES / "mixed.log").read_bytes().splitlines(keepends=True)
    return lines[0], lines[2], lines[3]


def _send(address: tuple[str, int], *payloads: bytes) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.bind((_LOOPBACK, 0))
        for payload in payloads:
            assert sender.sendto(payload, address) == len(payload)
        return sender.getsockname()[1]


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
            "udp",
            "--host",
            _LOOPBACK,
            "--port",
            "0",
            "--parser",
            "auto",
            "--db",
            str(database),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            assert process.stderr is not None
            ready, _, _ = select([process.stderr], [], [], _WAIT)
            assert ready, "Collector readiness message timed out"
            line = process.stderr.readline()
            match = re.fullmatch(
                r"logbridge: collecting udp on 127\.0\.0\.1:(\d+)\n", line
            )
            assert match is not None, line
            yield process, (_LOOPBACK, int(match.group(1)))
        finally:
            if process.poll() is None:
                process.kill()


@contextmanager
def _running_collector(
    database: Path,
    *,
    parser_name: str = "auto",
    max_message_bytes: int = 8192,
    queue_capacity: int = 256,
) -> Iterator[tuple[tuple[str, int], Event, Future[CollectorStats]]]:
    stop = Event()
    address: Queue[tuple[str, int]] = Queue()
    with ThreadPoolExecutor(max_workers=1) as executor:
        result = executor.submit(
            collect_udp,
            database,
            stop.is_set,
            port=0,
            parser_name=parser_name,
            max_message_bytes=max_message_bytes,
            queue_capacity=queue_capacity,
            on_ready=lambda host, port: address.put((host, port)),
        )
        try:
            yield address.get(timeout=_WAIT), stop, result
        finally:
            stop.set()


def test_mixed_udp_collection_returns_persisted_events_on_ctrl_c(
    tmp_path: Path,
) -> None:
    database = tmp_path / "collector.sqlite3"
    ufw, ssh, nginx = _records()
    ufw = b"<34>" + ufw.removesuffix(b"\n") + b"\r\n"
    ssh = b"<86>" + ssh
    before = datetime.now(UTC)
    with _running_cli(database) as (process, address):
        sender_port = _send(
            address,
            ufw,
            b"\xff\xfesynthetic invalid UTF-8",
            ssh,
            b"[UFW ALLOW]",
            b"synthetic unrelated log",
            nginx,
        )
        _wait_for_events(database, 3)
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=_WAIT)

    assert process.returncode == 0, stderr
    assert stdout == ""
    assert "received=6 accepted=3 rejected=3 dropped=0" in stderr
    assert "synthetic unrelated log" not in stderr
    saved = _saved(database)
    assert len(saved) == 3
    events = [json.loads(payload) for _, payload, _ in saved]
    assert [event["parser_id"] for event in events] == ["ufw", "ssh", "nginx"]
    assert [event["source_ip"] for event in events] == [
        "192.0.2.10",
        "198.51.100.20",
        "192.0.2.25",
    ]
    assert events[0]["source_port"] == 51514
    assert events[1]["source_port"] == 49152
    assert events[1]["normalized_timestamp"] is None
    assert events[2]["http_status"] == 403

    for datagram, event, (event_id, serialized, digest) in zip(
        (ufw, ssh, nginx), events, saved, strict=True
    ):
        assert event["raw_log"] == datagram.decode()
        assert digest == sha256(serialized.encode()).hexdigest()
        assert "sender_ip" not in event
        assert "received_at" not in event
        provenance = load_udp_provenance(database, event_id)
        assert provenance is not None
        assert provenance.payload == datagram
        assert provenance.sender_ip == _LOOPBACK
        assert provenance.sender_port == sender_port
        assert provenance.transport == "udp"
        assert before <= provenance.received_at <= datetime.now(UTC)
        assert provenance.received_at.utcoffset() == UTC.utcoffset(None)

        for command in ("get", "verify"):
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "logbridge",
                    command,
                    event_id,
                    "--db",
                    database,
                ],
                cwd=tmp_path,
                capture_output=True,
                text=True,
                check=False,
                timeout=_WAIT,
            )
            assert result.returncode == 0, result.stderr
            if command == "get":
                assert result.stdout == serialized + "\n"
            else:
                assert event_id in result.stdout
                assert "verified" in result.stdout.lower()


def test_udp_rejects_oversized_datagram_without_parsing_truncated_prefix(
    tmp_path: Path,
) -> None:
    database = tmp_path / "events.sqlite3"
    _, _, nginx = _records()
    nginx = nginx.removesuffix(b"\n")
    with _running_collector(
        database, max_message_bytes=len(nginx), parser_name="nginx"
    ) as (address, stop, result):
        _send(address, nginx + b"x", nginx + b"x" * 4096, nginx)
        _wait_for_events(database, 1)
        stop.set()
        stats = result.result(timeout=_WAIT)

    assert (stats.received, stats.accepted, stats.rejected, stats.dropped) == (
        3,
        1,
        2,
        0,
    )
    [(event_id, serialized, _)] = _saved(database)
    assert json.loads(serialized)["raw_log"] == nginx.decode()
    provenance = load_udp_provenance(database, event_id)
    assert provenance is not None and provenance.payload == nginx


def test_explicit_udp_parser_keeps_other_formats_out_of_store(tmp_path: Path) -> None:
    database = tmp_path / "events.sqlite3"
    ufw, ssh, nginx = _records()
    with _running_collector(database, parser_name="ssh") as (address, stop, result):
        _send(address, ufw, nginx, ssh)
        _wait_for_events(database, 1)
        stop.set()
        stats = result.result(timeout=_WAIT)

    assert (stats.received, stats.accepted, stats.rejected, stats.dropped) == (
        3,
        1,
        2,
        0,
    )
    [(_, payload, _)] = _saved(database)
    assert json.loads(payload)["parser_id"] == "ssh"


def test_udp_queue_reports_drops_and_drains_an_enqueued_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "events.sqlite3"
    first_write = Event()
    release_writer = Event()
    all_attempted = Event()
    save_event = collector.save_udp_event
    attempted = 0

    class ObservedQueue(Queue):
        def put_nowait(self, item: object) -> None:
            nonlocal attempted
            try:
                super().put_nowait(item)
            finally:
                attempted += 1
                if attempted == 5:
                    all_attempted.set()

    def hold_write(*args, **kwargs) -> None:
        first_write.set()
        assert release_writer.wait(timeout=_WAIT), "Writer release timed out"
        save_event(*args, **kwargs)

    monkeypatch.setattr(collector, "Queue", ObservedQueue)
    monkeypatch.setattr(collector, "save_udp_event", hold_write)
    ufw, ssh, nginx = _records()
    with _running_collector(database, queue_capacity=1) as (address, stop, result):
        try:
            _send(address, ufw)
            assert first_write.wait(timeout=_WAIT)
            _send(address, ssh, nginx, nginx, nginx)
            assert all_attempted.wait(timeout=_WAIT)
        finally:
            stop.set()
            release_writer.set()
        stats = result.result(timeout=_WAIT)

    assert (stats.received, stats.accepted, stats.rejected, stats.dropped) == (
        5,
        2,
        0,
        3,
    )
    assert [json.loads(item[1])["parser_id"] for item in _saved(database)] == [
        "ufw",
        "ssh",
    ]


def test_udp_provenance_failure_rolls_back_the_event_and_keeps_old_digest(
    tmp_path: Path,
) -> None:
    database = tmp_path / "events.sqlite3"
    historical = '{"event_id":"history","raw_log":"synthetic history"}'
    with open_udp_database(database) as connection:
        insert_event(connection, "history", historical)
        with connection:
            connection.execute(
                """
                CREATE TRIGGER fail_udp_provenance BEFORE INSERT ON udp_event_provenance
                BEGIN
                    SELECT RAISE(ABORT, 'synthetic provenance failure');
                END
                """
            )
    previous = _saved(database)

    with _running_cli(database) as (process, address):
        _send(address, _records()[0])
        stdout, stderr = process.communicate(timeout=_WAIT)

    assert process.returncode != 0
    assert stdout == ""
    assert "database error" in stderr
    assert "received=1 accepted=0 rejected=0 dropped=1" in stderr
    assert _saved(database) == previous
    assert previous[0][2] == sha256(historical.encode()).hexdigest()
    assert load_udp_provenance(database, "history") is None
