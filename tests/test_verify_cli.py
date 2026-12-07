"""Exercise SQLite event integrity through separate CLI processes."""

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from hashlib import sha256
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RAW_LOG = "[UFW BLOCK] SRC=192.0.2.10 LABEL=synthetic-café\r\n"


def _run(*args: str | Path, cwd: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "logbridge", *args],
        cwd=cwd,
        env={
            **os.environ,
            "PYTHONPATH": str(ROOT / "src"),
            "PYTHONIOENCODING": "utf-8",
        },
        capture_output=True,
        check=False,
    )


def _parse(directory: Path, *args: str | Path) -> bytes:
    source = directory / "synthetic.log"
    source.write_bytes(RAW_LOG.encode("utf-8"))
    parsed = _run("parse", source, "--parser", "ufw", *args, cwd=directory)
    assert parsed.returncode == 0
    assert parsed.stderr == b""
    return parsed.stdout


def _payload_bytes(stdout: bytes) -> bytes:
    assert stdout.endswith(b"\n")
    return stdout.removesuffix(b"\n").removesuffix(b"\r")


def test_verify_matches_sha256_of_the_exact_emitted_payload(tmp_path: Path) -> None:
    database = tmp_path / "events #1.sqlite3"
    stdout = _parse(tmp_path, "--db", database)
    payload = _payload_bytes(stdout)
    event = json.loads(payload)
    event_id = event["event_id"]
    assert event["raw_log"] == RAW_LOG

    with closing(sqlite3.connect(database)) as connection:
        row = connection.execute(
            "SELECT event_json, sha256 FROM events WHERE event_id = ?", (event_id,)
        ).fetchone()
    assert row == (payload.decode("utf-8"), sha256(payload).hexdigest())

    before = database.read_bytes()
    verified = _run("verify", event_id, "--db", database, cwd=tmp_path)
    assert verified.returncode == 0
    assert verified.stderr == b""
    assert event_id.encode() in verified.stdout
    assert b"verified" in verified.stdout

    retrieved = _run("get", event_id, "--db", database, cwd=tmp_path)
    assert retrieved.returncode == 0
    assert retrieved.stderr == b""
    assert retrieved.stdout == stdout
    assert database.read_bytes() == before


@pytest.mark.parametrize(
    "change", ["raw_log", "action", "json_whitespace", "invalid_json"]
)
def test_verify_rejects_changed_payload(tmp_path: Path, change: str) -> None:
    database = tmp_path / "events.sqlite3"
    payload = _payload_bytes(_parse(tmp_path, "--db", database)).decode("utf-8")
    event = json.loads(payload)
    event_id = event["event_id"]

    if change == "raw_log":
        changed = payload.replace("synthetic-", "Synthetic-", 1)
        assert json.loads(changed) == {
            **event,
            "raw_log": RAW_LOG.replace("synthetic-", "Synthetic-"),
        }
        differences = sum(
            before != after for before, after in zip(payload, changed, strict=True)
        )
        assert differences == 1
    elif change == "action":
        changed = json.dumps({**event, "action": "allow"})
        assert event["action"] == "block"
    elif change == "json_whitespace":
        changed = f" {payload}"
        assert json.loads(changed) == event
    else:
        changed = f"{payload}]"

    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "UPDATE events SET event_json = ? WHERE event_id = ?", (changed, event_id)
        )

    before = database.read_bytes()
    verified = _run("verify", event_id, "--db", database, cwd=tmp_path)
    assert verified.returncode == 1
    assert verified.stdout == b""
    assert event_id.encode() in verified.stderr
    assert b"digest mismatch" in verified.stderr
    assert database.read_bytes() == before


def test_legacy_reads_leave_database_unchanged_and_ingestion_does_not_backfill(
    tmp_path: Path,
) -> None:
    database = tmp_path / "legacy.sqlite3"
    legacy_stdout = _parse(tmp_path)
    legacy_payload = _payload_bytes(legacy_stdout).decode("utf-8")
    legacy_id = json.loads(legacy_payload)["event_id"]
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            """
            CREATE TABLE events (
                event_id TEXT NOT NULL PRIMARY KEY,
                event_json TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "INSERT INTO events (event_id, event_json) VALUES (?, ?)",
            (legacy_id, legacy_payload),
        )

    before = database.read_bytes()
    retrieved = _run("get", legacy_id, "--db", database, cwd=tmp_path)
    assert retrieved.returncode == 0
    assert retrieved.stderr == b""
    assert retrieved.stdout == legacy_stdout
    legacy = _run("verify", legacy_id, "--db", database, cwd=tmp_path)
    assert legacy.returncode == 1
    assert legacy.stdout == b""
    assert legacy_id.encode() in legacy.stderr
    assert b"no recorded digest" in legacy.stderr
    assert database.read_bytes() == before

    new_payload = _payload_bytes(_parse(tmp_path, "--db", database))
    new_id = json.loads(new_payload)["event_id"]
    with closing(sqlite3.connect(database)) as connection:
        recorded = dict(connection.execute("SELECT event_id, sha256 FROM events"))
    assert recorded == {legacy_id: None, new_id: sha256(new_payload).hexdigest()}
    retrieved = _run("get", legacy_id, "--db", database, cwd=tmp_path)
    assert retrieved.returncode == 0
    assert retrieved.stdout == legacy_stdout
    legacy = _run("verify", legacy_id, "--db", database, cwd=tmp_path)
    assert legacy.returncode == 1
    assert b"no recorded digest" in legacy.stderr
    verified = _run("verify", new_id, "--db", database, cwd=tmp_path)
    assert verified.returncode == 0
    assert new_id.encode() in verified.stdout


def test_verify_reports_missing_event(tmp_path: Path) -> None:
    database = tmp_path / "events.sqlite3"
    _parse(tmp_path, "--db", database)

    verified = _run("verify", "unknown-event", "--db", database, cwd=tmp_path)

    assert verified.returncode == 1
    assert verified.stdout == b""
    assert b"unknown-event" in verified.stderr
    assert b"event ID not found" in verified.stderr


def test_verify_does_not_create_a_missing_database(tmp_path: Path) -> None:
    database = tmp_path / "missing.sqlite3"

    verified = _run("verify", "unknown-event", "--db", database, cwd=tmp_path)

    assert verified.returncode == 1
    assert verified.stdout == b""
    assert b"database does not exist" in verified.stderr
    assert not database.exists()
