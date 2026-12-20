"""Exercise optional SQLite storage through separate CLI processes."""

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "datasets" / "samples"
MIXED = SAMPLES / "mixed.log"


def _run(*args: str | Path, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "logbridge", *args],
        cwd=cwd,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        check=False,
    )


def test_mixed_events_round_trip_in_separate_processes(tmp_path: Path) -> None:
    database = tmp_path / "events #1.sqlite3"
    parsed = _run("parse", MIXED, "--parser", "auto", "--db", database, cwd=tmp_path)

    assert parsed.returncode == 1
    assert parsed.stderr.splitlines() == [f"logbridge: {MIXED}:2: unrecognized format"]
    events = [json.loads(line) for line in parsed.stdout.splitlines()]
    assert [event["parser_id"] for event in events] == ["ufw", "ssh", "nginx", "ufw"]
    assert len({event["event_id"] for event in events}) == 4

    for event in events:
        retrieved = _run("get", event["event_id"], "--db", database, cwd=tmp_path)
        assert retrieved.returncode == 0
        assert retrieved.stderr == ""
        assert json.loads(retrieved.stdout) == event


def test_get_reports_missing_event_id(tmp_path: Path) -> None:
    database = tmp_path / "events.sqlite3"
    parsed = _run(
        "parse", SAMPLES / "ufw.log", "--parser", "ufw", "--db", database, cwd=tmp_path
    )
    assert parsed.returncode == 0

    retrieved = _run("get", "unknown'event", "--db", database, cwd=tmp_path)

    assert retrieved.returncode == 1
    assert "event ID not found" in retrieved.stderr
    assert retrieved.stdout == ""


def test_get_does_not_create_a_missing_database(tmp_path: Path) -> None:
    database = tmp_path / "missing.sqlite3"

    retrieved = _run("get", "missing", "--db", database, cwd=tmp_path)

    assert retrieved.returncode == 1
    assert "database does not exist" in retrieved.stderr
    assert retrieved.stdout == ""
    assert not database.exists()


def test_parse_without_database_creates_no_files(tmp_path: Path) -> None:
    parsed = _run("parse", MIXED, "--parser", "auto", cwd=tmp_path)

    assert parsed.returncode == 1
    assert parsed.stderr.splitlines() == [f"logbridge: {MIXED}:2: unrecognized format"]
    events = [json.loads(line) for line in parsed.stdout.splitlines()]
    assert [event["parser_id"] for event in events] == ["ufw", "ssh", "nginx", "ufw"]
    assert not list(tmp_path.iterdir())


def test_parse_does_not_emit_event_when_write_fails(tmp_path: Path) -> None:
    database = tmp_path / "events.sqlite3"
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "CREATE TABLE events (event_id TEXT PRIMARY KEY, event_json TEXT NOT NULL)"
        )
        connection.execute(
            """
            CREATE TRIGGER fail_after_first_event BEFORE INSERT ON events
            WHEN EXISTS (SELECT 1 FROM events)
            BEGIN
                SELECT RAISE(ABORT, 'synthetic write failure');
            END
            """
        )

    parsed = _run("parse", MIXED, "--parser", "auto", "--db", database, cwd=tmp_path)

    assert parsed.returncode == 1
    assert f"logbridge: {MIXED}:2: unrecognized format" in parsed.stderr
    assert "storage error" in parsed.stderr
    assert "synthetic write failure" not in parsed.stderr
    assert "SQLITE_CONSTRAINT_TRIGGER" in parsed.stderr
    event = json.loads(parsed.stdout)
    first_line = MIXED.read_text(encoding="utf-8").splitlines(keepends=True)[0]
    assert event["raw_log"] == first_line
    retrieved = _run("get", event["event_id"], "--db", database, cwd=tmp_path)
    assert retrieved.returncode == 0
    assert json.loads(retrieved.stdout) == event
