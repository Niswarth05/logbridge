"""Exercise collector monitoring and the API against live loopback traffic."""

import json
import socket
import sqlite3
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from importlib import import_module
from pathlib import Path
from queue import Queue
from threading import Event
from time import monotonic, sleep
from uuid import uuid4

import pytest

from logbridge.collector import CollectorError, CollectorStats, collect_udp
from logbridge.collector_storage import open_udp_database, save_udp_event
from logbridge.parsers.registry import record_parser
from logbridge.storage import load_event
from logbridge.tcp_collector import collect_tcp

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
TestClient = import_module("fastapi.testclient").TestClient
create_app = import_module("logbridge.api").create_app

_API = "/api/v1"
_ORIGIN = "http://localhost"
_SAMPLES = Path(__file__).resolve().parents[1] / "datasets" / "samples"
_UFW, _, _SSH, _NGINX, _ALLOW = (_SAMPLES / "mixed.log").read_bytes().splitlines()


@contextmanager
def _listener(
    database: Path, transport: str
) -> Iterator[tuple[tuple[str, int], Event, Future[CollectorStats]]]:
    stop = Event()
    ready: Queue[tuple[str, int]] = Queue()
    collect = collect_tcp if transport == "tcp" else collect_udp
    with ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(
            collect,
            database,
            stop.is_set,
            port=0,
            on_ready=lambda host, port: ready.put((host, port)),
        )
        try:
            yield ready.get(timeout=10), stop, result
        finally:
            stop.set()


def _await(predicate) -> None:
    deadline = monotonic() + 10
    while not predicate():
        assert monotonic() < deadline, "Timed out waiting for collector state"
        sleep(0.02)


def _saved_count(database: Path) -> int:
    with closing(sqlite3.connect(database)) as connection:
        return connection.execute("SELECT count(*) FROM events").fetchone()[0]


def _mutation_headers(client) -> dict[str, str]:
    token = client.get(f"{_API}/imports/csrf").json()["token"]
    return {"Origin": _ORIGIN, "X-LogBridge-CSRF": token}


def test_collection_endpoints_with_legacy_empty_database(tmp_path: Path) -> None:
    database = tmp_path / "empty.db"
    database.touch()
    with TestClient(create_app(database), base_url=_ORIGIN) as client:
        for route, key in (
            ("sources", "sources"),
            ("collections/sessions", "sessions"),
            ("collections/diagnostics", "diagnostics"),
        ):
            page = client.get(f"{_API}/{route}?limit=1").json()
            assert page == {key: [], "total": 0, "limit": 1, "offset": 0}
        assert client.get(f"{_API}/collections/stats").json()["received"] == 0
        filters = client.get(
            f"{_API}/events", params={"observed_ip": "127.0.0.1", "transport": "tcp"}
        ).json()
        assert filters["events"] == []
        assert client.get(f"{_API}/sources?limit=101").status_code == 422
        assert client.get(f"{_API}/sources/tcp/not-an-ip").status_code == 422
        assert client.get(f"{_API}/sources/tcp/127.0.0.1").status_code == 404
        assert (
            client.get(
                f"{_API}/sources", headers={"Host": "example.invalid"}
            ).status_code
            == 400
        )
    assert database.read_bytes() == b""


def test_simultaneous_collectors_imports_and_reads(tmp_path: Path) -> None:
    database = tmp_path / "events.db"
    with (
        _listener(database, "udp") as (udp, stop_udp, udp_result),
        _listener(database, "tcp") as (tcp, stop_tcp, tcp_result),
        TestClient(create_app(database), base_url=_ORIGIN) as client,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
        socket.create_connection(tcp, timeout=5) as stream,
        ThreadPoolExecutor(max_workers=2) as workers,
    ):
        headers = _mutation_headers(client)
        preview = client.post(
            f"{_API}/imports/preview?parser=auto",
            content=_ALLOW,
            headers={
                **headers,
                "Content-Type": "application/octet-stream",
                "X-LogBridge-Filename": "synthetic.log",
            },
        ).json()
        initial = client.get(f"{_API}/collections/sessions").json()["sessions"]
        session_by_transport = {row["transport"]: row["session_id"] for row in initial}
        assert set(session_by_transport) == {"tcp", "udp"}
        assert {row["status"] for row in initial} == {"running"}
        assert {row["transport"]: row["listen_port"] for row in initial} == {
            "udp": udp[1],
            "tcp": tcp[1],
        }
        _await(
            lambda: (
                client.get(f"{_API}/collections/stats").json()["active_tcp_connections"]
                == 1
            )
        )

        assert client.get(f"{_API}/stats").json()["total_events"] == 0
        first = workers.submit(sender.sendto, b"synthetic unrecognized payload", udp)
        commit = workers.submit(
            client.post,
            f"{_API}/imports/{preview['import_id']}/commit",
            headers=headers,
            json={},
        )
        sender.sendto(_UFW, udp)
        stream.sendall(_SSH + b"\n" + _NGINX + b"\n")
        _await(lambda: client.get(f"{_API}/events").json()["total"] == 4)
        assert (
            first.result(timeout=5) > 0 and commit.result(timeout=5).status_code == 200
        )
        overview = client.get(f"{_API}/stats").json()
        assert overview["total_events"] == 4
        assert overview["by_parser"] == {"ufw": 2, "ssh": 1, "nginx": 1}
        stop_udp.set()
        stop_tcp.set()
        assert udp_result.result(timeout=5) == CollectorStats(2, 1, 1, 0)
        assert tcp_result.result(timeout=5) == CollectorStats(2, 2, 0, 0)

        sessions = client.get(f"{_API}/collections/sessions").json()["sessions"]
        assert {row["status"] for row in sessions} == {"stopped"}
        assert all(
            row["ended_at"] and row["heartbeat_at"] >= row["started_at"]
            for row in sessions
        )
        stats = client.get(f"{_API}/collections/stats").json()
        assert (
            stats["received"],
            stats["accepted"],
            stats["rejected"],
            stats["dropped"],
        ) == (4, 3, 1, 0)
        assert stats["active_tcp_connections"] == 0
        assert stats["by_transport"] == {"tcp": 2, "udp": 1}
        assert stats["by_parser"] == {"ssh": 1, "ufw": 1, "nginx": 1}
        assert sum(row["accepted"] for row in stats["activity"]) == 3

        peers = client.get(f"{_API}/sources").json()["sources"]
        assert {
            (peer["observed_ip"], peer["transport"], peer["accepted"]) for peer in peers
        } == {("127.0.0.1", "udp", 1), ("127.0.0.1", "tcp", 2)}
        peer_path = f"{_API}/sources/tcp/127.0.0.1"
        peer = client.get(peer_path).json()
        assert peer["session_ids"] == [session_by_transport["tcp"]]
        assert peer["parsers"] == {"ssh": 1, "nginx": 1}
        assert peer["first_seen"] <= peer["last_seen"]
        assert client.patch(peer_path, json={"label": "test"}).status_code == 403
        assert (
            client.patch(
                peer_path,
                headers={**headers, "Origin": "http://localhost:8080"},
                json={"label": "test"},
            ).status_code
            == 403
        )
        assert (
            client.patch(
                peer_path, headers=headers, json={"label": "<b>Lab relay</b>"}
            ).status_code
            == 204
        )
        assert client.get(peer_path).json()["label"] == "<b>Lab relay</b>"
        assert (
            client.patch(peer_path, headers=headers, json={"label": None}).status_code
            == 204
        )
        assert client.get(peer_path).json()["label"] is None

        response = client.get(
            f"{_API}/events",
            params={
                "collection_session": session_by_transport["tcp"],
                "observed_ip": "127.0.0.1",
                "transport": "tcp",
                "source_ip": "198.51.100.20",
                "limit": 1,
            },
        ).json()
        assert response["total"] == 1
        [saved] = response["events"]
        event_id = saved["event_id"]
        detail = client.get(f"{_API}/events/{event_id}").json()
        provenance = detail.pop("transport_provenance")
        assert detail == json.loads(load_event(database, event_id))
        assert (
            provenance["observed_ip"] == "127.0.0.1"
            and provenance["peer_port"] == stream.getsockname()[1]
        )
        assert provenance["session_id"] == session_by_transport["tcp"]
        assert provenance["payload_bytes"] == len(_SSH)
        assert provenance["payload_sha256"] == sha256(_SSH).hexdigest()
        for item in client.get(f"{_API}/events").json()["events"]:
            assert (
                client.get(f"{_API}/events/{item['event_id']}/verify").json()["status"]
                == "verified"
            )

        diagnostics = client.get(f"{_API}/collections/diagnostics")
        assert "synthetic unrecognized payload" not in diagnostics.text
        assert any(
            row["code"] == "parser_rejected"
            for row in diagnostics.json()["diagnostics"]
        )


def test_stale_and_failed_sessions_and_atomic_event_failure(tmp_path: Path) -> None:
    database = tmp_path / "events.db"
    parser = record_parser("ufw")
    historical = parser(_UFW.decode())
    with open_udp_database(database) as connection:
        save_udp_event(
            connection,
            historical,
            payload=_UFW,
            sender_ip="127.0.0.2",
            sender_port=1514,
            received_at=datetime.now(UTC),
        )
        with connection:
            connection.execute("""CREATE TRIGGER reject_provenance BEFORE INSERT ON udp_event_provenance
                BEGIN SELECT RAISE(ABORT, 'synthetic private statement'); END""")
    original = load_event(database, str(historical.event_id))

    with (
        _listener(database, "udp") as (address, _, result),
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
    ):
        sender.sendto(_UFW, address)
        with pytest.raises(CollectorError, match="database error"):
            result.result(timeout=5)

    stale = str(uuid4())
    then = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            """INSERT INTO collector_sessions
            (session_id, transport, listen_host, listen_port, started_at, heartbeat_at,
             received, accepted, rejected, dropped, active_connections, status)
            VALUES (?, 'tcp', '127.0.0.1', 1514, ?, ?, 0, 0, 0, 0, 1, 'running')""",
            (stale, then, then),
        )
    with TestClient(create_app(database), base_url=_ORIGIN) as client:
        report = client.get(f"{_API}/collections/sessions")
        assert "private statement" not in report.text
        sessions = {row["status"]: row for row in report.json()["sessions"]}
        assert sessions["stale"]["session_id"] == stale
        assert sessions["stale"]["ended_at"] is None
        assert sessions["failed"]["failure_code"] == "database_error"
        assert sessions["failed"]["ended_at"] and sessions["failed"]["dropped"] == 1
        assert (
            client.get(f"{_API}/collections/stats").json()["active_tcp_connections"]
            == 0
        )
        old = client.get(f"{_API}/events/{historical.event_id}").json()
        assert old["transport_provenance"]["session_id"] is None
        assert (
            client.get(f"{_API}/events/{historical.event_id}/verify").json()["status"]
            == "verified"
        )
    assert _saved_count(database) == 1
    assert load_event(database, str(historical.event_id)) == original
