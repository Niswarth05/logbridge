"""Exercise read-only event search through the CLI."""

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from logbridge.search import EventQuery

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "datasets" / "samples"


@pytest.mark.parametrize("field", ["limit", "offset"])
def test_search_query_rejects_missing_pagination_values(field: str) -> None:
    with pytest.raises(ValueError, match=f"--{field}"):
        EventQuery(**{field: None})


def _run(cwd: Path, *args: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "logbridge", *args],
        cwd=cwd,
        env={
            **os.environ,
            "PYTHONPATH": str(ROOT / "src"),
            "PYTHONIOENCODING": "utf-8",
        },
        capture_output=True,
        text=True,
        check=False,
    )


def _search(database: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return _run(database.parent, "search", "--db", database, *args)


def _ids(result: subprocess.CompletedProcess[str]) -> list[str]:
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    return [json.loads(line)["event_id"] for line in result.stdout.splitlines()]


def _create_legacy_database(database: Path, events: list[dict[str, object]]) -> None:
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "CREATE TABLE events (event_id TEXT PRIMARY KEY, event_json TEXT NOT NULL)"
        )
        connection.executemany(
            "INSERT INTO events (event_id, event_json) VALUES (?, ?)",
            [
                (event["event_id"], json.dumps(event, separators=(", ", ": ")))
                for event in events
            ],
        )


@pytest.fixture
def database(tmp_path: Path) -> Path:
    path = tmp_path / "events #1.sqlite3"
    _create_legacy_database(
        path,
        [
            {
                "event_id": "d",
                "parser_id": "ufw",
                "source_ip": "192.0.2.10",
                "normalized_timestamp": "2026-02-10T02:30:00+00:00",
                "network_protocol": "UDP",
                "action": "allow",
            },
            {
                "event_id": "b",
                "parser_id": "ssh",
                "source_ip": "198.51.100.10",
                "source_port": 53321,
                "event_type": "login",
                "outcome": "failure",
                "normalized_timestamp": None,
                "processed_at": "2026-02-10T02:30:00+00:00",
            },
            {
                "event_id": "a",
                "parser_id": "ufw",
                "source_ip": "192.0.2.10",
                "destination_ip": "2001:db8::1",
                "source_port": 0,
                "destination_port": 443,
                "event_type": "firewall",
                "network_protocol": "TCP",
                "action": "block",
                "normalized_timestamp": "2026-02-10T02:30:00+00:00",
            },
            {
                "event_id": "c",
                "parser_id": "nginx",
                "source_ip": "203.0.113.4",
                "event_type": "http_activity",
                "http_status": 403,
                "normalized_timestamp": "2026-02-10T02:30:00.000001+00:00",
            },
        ],
    )
    return path


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        ((), ["c", "a", "d", "b"]),
        (("--parser", "ssh"), ["b"]),
        (("--source-ip", "192.0.2.10"), ["a", "d"]),
        (("--destination-ip", "2001:0db8:0:0::1"), ["a"]),
        (("--source-port", "0"), ["a"]),
        (("--destination-port", "443"), ["a"]),
        (("--event-type", "login"), ["b"]),
        (("--protocol", "tcp"), ["a"]),
        (("--outcome", "failure"), ["b"]),
        (("--http-status", "403"), ["c"]),
        (("--action", "block"), ["a"]),
        (("--source-ip", "192.0.2.10", "--protocol", "udp"), ["d"]),
        (("--parser", "ssh", "--http-status", "403"), []),
        (("--source-ip", "203.0.113.99"), []),
    ],
)
def test_search_filters(
    database: Path, arguments: tuple[str, ...], expected: list[str]
) -> None:
    assert _ids(_search(database, *arguments)) == expected


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        (("--since", "2026-02-10T08:00:00+05:30"), ["c", "a", "d"]),
        (("--until", "2026-02-10T02:30:00Z"), ["a", "d"]),
        (
            ("--since", "2026-02-10T02:30:00Z", "--until", "2026-02-10T02:30:00Z"),
            ["a", "d"],
        ),
        (
            (
                "--since",
                "2026-02-10T02:30:00.000001Z",
                "--until",
                "2026-02-10T02:30:00.000001Z",
            ),
            ["c"],
        ),
        (("--parser", "ssh", "--since", "2020-01-01T00:00:00Z"), []),
    ],
)
def test_search_uses_inclusive_normalized_timestamp_bounds(
    database: Path, arguments: tuple[str, ...], expected: list[str]
) -> None:
    assert _ids(_search(database, *arguments)) == expected


def test_search_paginates_ties_and_counts_without_pagination(database: Path) -> None:
    assert _ids(_search(database, "--limit", "2")) == ["c", "a"]
    assert _ids(_search(database, "--limit", "2", "--offset", "2")) == ["d", "b"]
    assert _ids(_search(database, "--offset", "4")) == []

    counted = _search(
        database, "--parser", "ufw", "--limit", "1", "--offset", "999", "--count"
    )
    assert counted.returncode == 0
    assert counted.stdout == "2\n"
    assert counted.stderr == ""
    empty = _search(database, "--source-ip", "203.0.113.99", "--count")
    assert empty.returncode == 0
    assert empty.stdout == "0\n"


def test_search_defaults_to_a_hundred_results(tmp_path: Path) -> None:
    database = tmp_path / "many.sqlite3"
    _create_legacy_database(database, [{"event_id": f"{id_:03}"} for id_ in range(103)])
    assert _ids(_search(database)) == [f"{id_:03}" for id_ in range(100)]
    assert _ids(_search(database, "--offset", "100")) == ["100", "101", "102"]
    assert len(_ids(_search(database, "--limit", "103"))) == 103
    counted = _search(database, "--count")
    assert counted.returncode == 0
    assert counted.stdout == "103\n"


@pytest.mark.parametrize(
    "arguments",
    [
        ("--source-ip", "999.0.0.1"),
        ("--destination-ip", "not-an-address"),
        ("--source-port", "-1"),
        ("--destination-port", "65536"),
        ("--http-status", "999"),
        ("--limit", "0"),
        ("--limit", str(2**63)),
        ("--offset", "-1"),
        ("--offset", str(2**63)),
        ("--since", "2026-02-10T02:30:00"),
        ("--until", "not-a-timestamp"),
        ("--since", "2026-02-10T02:31:00Z", "--until", "2026-02-10T02:30:00Z"),
    ],
)
def test_search_rejects_invalid_filters(
    database: Path, arguments: tuple[str, ...]
) -> None:
    result = _search(database, *arguments)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "error" in result.stderr


def test_search_returns_stored_json_and_leaves_legacy_database_unchanged(
    database: Path,
) -> None:
    before = database.read_bytes()
    with closing(sqlite3.connect(database)) as connection:
        payload = connection.execute(
            "SELECT event_json FROM events WHERE event_id = ?", ("a",)
        ).fetchone()[0]
    result = _search(database, "--action", "block")
    assert result.returncode == 0
    assert result.stdout == f"{payload}\n"
    assert database.read_bytes() == before


def test_search_preserves_ingested_payload_and_digest(tmp_path: Path) -> None:
    database = tmp_path / "events.sqlite3"
    parsed = _run(
        tmp_path, "parse", SAMPLES / "mixed.log", "--parser", "auto", "--db", database
    )
    assert parsed.returncode == 1
    nginx_line = next(
        line
        for line in parsed.stdout.splitlines(keepends=True)
        if json.loads(line)["parser_id"] == "nginx"
    )
    event_id = json.loads(nginx_line)["event_id"]
    before = database.read_bytes()

    result = _search(database, "--http-status", "403")
    assert result.returncode == 0
    assert result.stdout == nginx_line

    retrieved = _run(tmp_path, "get", event_id, "--db", database)
    assert retrieved.returncode == 0
    assert retrieved.stdout == nginx_line
    verified = _run(tmp_path, "verify", event_id, "--db", database)
    assert verified.returncode == 0
    assert database.read_bytes() == before


def test_search_does_not_create_a_missing_database(tmp_path: Path) -> None:
    database = tmp_path / "missing.sqlite3"
    result = _search(database)
    assert result.returncode == 1
    assert result.stdout == ""
    assert "database does not exist" in result.stderr
    assert not database.exists()
