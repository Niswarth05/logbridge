"""Exercise unknown-record retention over real loopback UDP and TCP."""

import json
import re
import signal
import socket
import sqlite3
import subprocess
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from select import select
from time import monotonic, sleep

import pytest

from logbridge.collector import DEFAULT_MAX_MESSAGE_BYTES
from logbridge.collector_storage import load_tcp_provenance, load_udp_provenance
from logbridge.storage import connect_read_only, verify_event

_SAMPLES = Path(__file__).resolve().parents[1] / "datasets" / "samples"
_LOOPBACK = "127.0.0.1"
_WAIT = 10
_UNKNOWN = (
    b"<34>"
    + (_SAMPLES / "declarative" / "firewall.txt").read_bytes().rstrip(b"\r\n")
    + b"\r\n"
)
_UFW = (_SAMPLES / "mixed.log").read_bytes().splitlines()[0]


@contextmanager
def _collector(
    database: Path, transport: str, *, retain_unknown: bool, strategy: str = "latest"
) -> Iterator[tuple[subprocess.Popen[str], tuple[str, int]]]:
    arguments = [
        sys.executable,
        "-m",
        "logbridge",
        "collect",
        "--transport",
        transport,
        "--port",
        "0",
        "--parser",
        "auto",
        "--db",
        str(database),
    ]
    if retain_unknown:
        arguments.extend(["--retain-unknown", "--unknown-retention", strategy])
    with subprocess.Popen(
        arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    ) as process:
        try:
            assert process.stderr is not None
            assert select([process.stderr], [], [], _WAIT)[0], "collector did not start"
            startup = process.stderr.readline()
            matches = re.fullmatch(
                rf"logbridge: collecting {transport} on 127\.0\.0\.1:(\d+)\n",
                startup,
            )
            assert matches is not None, startup
            yield process, (_LOOPBACK, int(matches[1]))
        finally:
            if process.poll() is None:
                process.kill()


def _finish(process: subprocess.Popen[str], *, received: int, rejected: int) -> None:
    process.send_signal(signal.SIGTERM)
    stdout, stderr = process.communicate(timeout=_WAIT)
    assert process.returncode == 0, stderr
    assert stdout == ""
    assert f"received={received} accepted=1 rejected={rejected} dropped=0" in stderr
    assert "SYN-FW" not in stderr


def _wait_for_events(database: Path, count: int) -> list[str]:
    deadline = monotonic() + _WAIT
    with closing(connect_read_only(database)) as connection:
        while True:
            rows = connection.execute("SELECT event_id FROM events").fetchall()
            if len(rows) == count:
                return [row[0] for row in rows]
            assert monotonic() < deadline, f"expected {count} accepted events"
            sleep(0.01)


def _unknown_json(database: Path, *arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, "-m", "logbridge", "unknown", *arguments, "--db", database],
        capture_output=True,
        text=True,
        timeout=_WAIT,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _counted(payload: bytes) -> bytes:
    return str(len(payload)).encode("ascii") + b" " + payload


def _reject_tcp_frame(
    address: tuple[str, int], data: bytes, *, incomplete: bool = False
) -> None:
    with socket.create_connection(address, timeout=_WAIT) as client:
        client.sendall(data)
        if incomplete:
            client.shutdown(socket.SHUT_WR)
        try:
            assert client.recv(1) == b""
        except ConnectionResetError:
            # Socket close with unread bytes can present as a reset.
            pass


def test_concurrent_collectors_retain_only_unrecognized_messages(
    tmp_path: Path,
) -> None:
    database = tmp_path / "collector.sqlite3"
    before = datetime.now(UTC)
    limit = DEFAULT_MAX_MESSAGE_BYTES
    tcp_unknown = _UNKNOWN.replace(b"lab-rule-03", b"lab-rule-04")
    with (
        _collector(database, "udp", retain_unknown=True) as (udp_process, udp),
        _collector(database, "tcp", retain_unknown=True) as (tcp_process, tcp),
        socket.socket(type=socket.SOCK_DGRAM) as sender,
        socket.create_connection(tcp, timeout=_WAIT) as stream,
    ):
        sender.bind((_LOOPBACK, 0))
        sender_port = sender.getsockname()[1]
        stream_port = stream.getsockname()[1]
        sender.sendto(_UNKNOWN, udp)
        stream.sendall(_counted(tcp_unknown))

        # Both collectors see recoverable rejected messages before a valid event.
        for payload in (
            b"\xff",
            b"[UFW BLOCK]",
            b"<999>" + _UNKNOWN,
            b"X" * (limit + 1),
        ):
            sender.sendto(payload, udp)
        sender.sendto(_UFW, udp)
        stream.sendall(b"\xff\n[UFW BLOCK]\n" + _counted(b"<999>" + _UNKNOWN))
        _reject_tcp_frame(tcp, b"0 invalid frame")
        _reject_tcp_frame(tcp, f"{limit + 1} ".encode())
        _reject_tcp_frame(tcp, _counted(_UNKNOWN)[:-1], incomplete=True)
        stream.sendall(_UFW + b"\r\n")

        event_ids = _wait_for_events(database, 2)
        _finish(udp_process, received=6, rejected=5)
        _finish(tcp_process, received=8, rejected=7)

    summary = _unknown_json(database, "list")
    assert "SYN-FW" not in json.dumps(summary)
    (group,) = summary["groups"]
    assert group["occurrences"] == group["retained_samples"] == 2
    result = _unknown_json(database, "show", group["group_id"])
    assert result["group"]["group_id"] == group["group_id"]
    samples = result["samples"]
    assert len(samples) == 2
    assert len({sample["sample_id"] for sample in samples}) == 2
    assert {sample["transport"] for sample in samples} == {"udp", "tcp"}

    with closing(connect_read_only(database)) as connection:
        sessions = dict(
            connection.execute("SELECT transport, session_id FROM collector_sessions")
        )
    for sample in samples:
        original = _UNKNOWN if sample["transport"] == "udp" else tcp_unknown
        assert sample["raw_record"].encode("utf-8") == original
        assert sample["sha256"] == sha256(original).hexdigest()
        assert sample["reason"] == "unrecognized format"
        assert sample["group_id"] == group["group_id"]
        assert sample["fingerprint_version"] == 1
        assert sample["source_type"] == "collector"
        assert sample["filename"] is sample["line_number"] is None
        assert sample["sender_ip"] == _LOOPBACK
        assert sample["sender_port"] == (
            sender_port if sample["transport"] == "udp" else stream_port
        )
        reception = datetime.fromisoformat(sample["received_at"])
        assert reception.utcoffset() == UTC.utcoffset(None)
        assert before <= reception <= datetime.now(UTC)
        assert sample["session_id"] == sessions[sample["transport"]]

    for event_id in event_ids:
        assert verify_event(database, event_id) == "verified"
    for load_provenance, port in (
        (load_udp_provenance, sender_port),
        (load_tcp_provenance, stream_port),
    ):
        (provenance,) = [
            record
            for event_id in event_ids
            if (record := load_provenance(database, event_id))
        ]
        assert provenance.payload == _UFW
        assert provenance.sender_ip == _LOOPBACK and provenance.sender_port == port


@pytest.mark.parametrize("transport", ["udp", "tcp"])
def test_collectors_do_not_retain_unknown_by_default(
    tmp_path: Path, transport: str
) -> None:
    database = tmp_path / "default.sqlite3"
    with _collector(database, transport, retain_unknown=False) as (process, address):
        if transport == "udp":
            with socket.socket(type=socket.SOCK_DGRAM) as sender:
                sender.sendto(_UNKNOWN, address)
                sender.sendto(_UFW, address)
        else:
            with socket.create_connection(address, timeout=_WAIT) as stream:
                stream.sendall(_counted(_UNKNOWN) + _counted(_UFW))
        _wait_for_events(database, 1)
        _finish(process, received=2, rejected=1)

    assert _unknown_json(database, "list")["groups"] == []


@pytest.mark.parametrize("strategy", ["latest", "representative"])
def test_concurrent_writers_enforce_one_shared_sample_limit(
    tmp_path: Path, strategy: str
) -> None:
    database = tmp_path / "shared.sqlite3"
    with (
        _collector(database, "udp", retain_unknown=True, strategy=strategy) as (
            udp_process,
            udp,
        ),
        _collector(database, "tcp", retain_unknown=True, strategy=strategy) as (
            tcp_process,
            tcp,
        ),
        socket.socket(type=socket.SOCK_DGRAM) as sender,
        socket.create_connection(tcp, timeout=_WAIT) as stream,
    ):
        for counter in range(10):
            payload = f"SYNTHETIC counter={counter}".encode()
            stream.sendall(_counted(payload))
            sender.sendto(payload, udp)
        sender.sendto(_UFW, udp)
        stream.sendall(_counted(_UFW))
        _wait_for_events(database, 2)
        _finish(udp_process, received=11, rejected=10)
        _finish(tcp_process, received=11, rejected=10)
    page = _unknown_json(database, "list")
    (group,) = page["groups"]
    assert group["occurrences"] == page["retention"]["observations"] == 20
    assert group["retained_samples"] == 5
    assert page["retention"]["evicted_samples"] == 15
    if strategy == "representative":
        assert (
            _unknown_json(database, "analyze", group["group_id"], "--variants")[
                "distinct"
            ]
            == 5
        )


def test_retention_failure_stops_collector_and_rolls_back(tmp_path: Path) -> None:
    database = tmp_path / "failure.sqlite3"
    with _collector(database, "udp", retain_unknown=True) as (process, target):
        with closing(sqlite3.connect(database)) as connection, connection:
            connection.execute(
                """CREATE TRIGGER reject_sample BEFORE INSERT ON unknown_samples
                   BEGIN SELECT RAISE(ABORT, 'SYN-FW synthetic failure'); END"""
            )
        with socket.socket(type=socket.SOCK_DGRAM) as sender:
            sender.sendto(_UNKNOWN, target)
        stdout, stderr = process.communicate(timeout=_WAIT)
        assert process.returncode == 1 and stdout == ""
        assert "database error" in stderr and "SYN-FW" not in stderr
        assert "received=1 accepted=0 rejected=1 dropped=0" in stderr
    page = _unknown_json(database, "list")
    assert page["groups"] == [] and page["retention"]["observations"] == 0
    with closing(connect_read_only(database)) as connection:
        assert connection.execute(
            "SELECT status, failure_code FROM collector_sessions"
        ).fetchall() == [("failed", "database_error")]
