"""SQLite event uniqueness and file protection."""

import sqlite3
from pathlib import Path

import pytest

from logbridge.cli import main
from logbridge.storage import insert_event, load_event, open_event_database


def test_duplicate_event_id_cannot_replace_a_committed_event(tmp_path: Path) -> None:
    database = tmp_path / "events.sqlite3"
    original = '{"event_id": "same-id", "raw_log": "original"}'
    replacement = '{"event_id": "same-id", "raw_log": "replacement"}'

    with open_event_database(database) as connection:
        insert_event(connection, "same-id", original)
        with pytest.raises(sqlite3.IntegrityError):
            insert_event(connection, "same-id", replacement)
        assert load_event(database, "same-id") == original


def test_database_cannot_replace_the_input_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "empty.log"
    log.touch()

    assert main(["parse", str(log), "--parser", "auto", "--db", str(log)]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "storage error" in output.err
    assert log.read_bytes() == b""
