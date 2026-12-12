"""Exercise the suggestion CLI against retained samples and historical evidence."""

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from logbridge import cli, unknown_storage
from logbridge.collector_storage import (
    load_udp_provenance,
    open_udp_database,
    save_udp_event,
)
from logbridge.parsers.ufw import UfwParser
from logbridge.storage import connect_read_only, load_event_with_digest, verify_event
from logbridge.unknown_analysis import analyze_samples


def _retain(db, records, capsys):
    source = db.parent / "confidential.log"
    source.write_bytes(records)
    assert (
        cli.main(
            [
                "parse",
                str(source),
                "--db",
                str(db),
                "--parser",
                "auto",
                "--retain-unknown",
            ]
        )
        == 1
    )
    parsed = capsys.readouterr()
    assert not parsed.out and parsed.err.count("unrecognized format") == len(
        records.splitlines()
    )
    assert cli.main(["unknown", "list", "--db", str(db)]) == 0
    (group,) = json.loads(capsys.readouterr().out)["groups"]
    return group["group_id"]


def test_one_read_only_snapshot_per_run_and_unchanged_evidence(
    tmp_path, capsys, monkeypatch
):
    db = tmp_path / "demo.db"
    raw = "[UFW BLOCK] SRC=192.0.2.1 DST=192.0.2.2 PROTO=TCP"
    event = UfwParser().parse(raw)
    event_id = str(event.event_id)
    with open_udp_database(db) as connection:
        save_udp_event(
            connection,
            event,
            payload=raw.encode(),
            sender_ip="127.0.0.1",
            sender_port=24151,
            received_at=datetime.now(UTC),
        )
    records = b"SRC=192.0.2.10 peer=192.0.2.3 password=private\nSRC=192.0.2.10 peer=2001:db8::3 password=private\n"
    group = _retain(db, records, capsys)
    historical = load_event_with_digest(db, event_id)
    provenance = load_udp_provenance(db, event_id)
    assert provenance and historical and historical[1]
    snapshot = db.read_bytes()
    args = [group, "--db", str(db)]
    assert cli.main(["unknown", "analyze", *args, "--json"]) == 0
    before = capsys.readouterr().out
    assert "private" in before and "192.0.2.10" in before
    calls = []

    def read_only(path):
        connection = connect_read_only(path)
        calls.append(path)
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            connection.execute("DELETE FROM events WHERE 0")
        connection.rollback()
        return connection

    with monkeypatch.context() as patch:
        patch.setattr(unknown_storage, "connect_read_only", read_only)
        outputs = []
        for flags in ([], ["--json"], ["--json"]):
            assert cli.main(["unknown", "suggest", *args, *flags]) == 0
            captured = capsys.readouterr()
            assert captured.err == ""
            assert all(
                word not in captured.out
                for word in (
                    "private",
                    "192.0.2.",
                    "2001:",
                    "confidential",
                    "127.0.0.1",
                    raw,
                )
            )
            outputs.append(captured.out)
        assert calls == [db] * 3
    human, machine, repeated = outputs
    assert "'SRC' -> source_ip" in human and "ambiguous_role" in human
    assert machine == repeated and len(machine.splitlines()) == 1
    result = json.loads(machine)
    assert result["group_id"] == group and result["suggested"][0]["support"] == 2
    assert set(result) == {
        "group_id",
        "mapping_version",
        "distinct_samples",
        "duplicate_samples",
        "analysis_status",
        "suggested",
        "unresolved",
        "warnings",
    }
    assert cli.main(["unknown", "analyze", *args, "--json"]) == 0
    assert capsys.readouterr().out == before
    assert verify_event(db, event_id) == "verified"
    assert historical == load_event_with_digest(db, event_id)
    assert provenance == load_udp_provenance(db, event_id)
    assert db.read_bytes() == snapshot


def test_duplicate_only_group_succeeds(tmp_path, capsys):
    db = tmp_path / "unknown.db"
    group = _retain(db, b"SRC=192.0.2.1\nSRC=192.0.2.1\r\n", capsys)
    args = ["unknown", "suggest", group, "--db", str(db)]
    assert cli.main(args) == 0
    text = capsys.readouterr().out
    assert "Suggested (0)" in text and "insufficient_evidence" in text
    assert cli.main([*args, "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["duplicate_samples"] == result["distinct_samples"] == 1
    assert not result["suggested"] and result["warnings"] == ["insufficient_evidence"]


def test_unsafe_keys_and_identifiers_are_escaped(monkeypatch, capsys):
    malicious = "peer\x1b[2J\n\t\r\u202e"
    analysis = analyze_samples(["peer=192.0.2.1", "peer=192.0.2.2"])
    analysis["fields"][0]["key"] = malicious
    analysis["key_support"] = {malicious: 2}
    monkeypatch.setattr(cli, "analyze_group", lambda path, group, **kwargs: analysis)
    args = ["unknown", "suggest", malicious, "--db", "unused"]
    assert cli.main(args) == 0
    human = capsys.readouterr().out
    assert ascii(malicious) in human
    assert cli.main([*args, "--json"]) == 0
    machine = capsys.readouterr().out
    assert len(machine.splitlines()) == 1
    assert json.loads(machine)["unresolved"][0]["key"] == malicious
    assert all(char not in human + machine for char in "\x1b\t\r\u202e")


def test_missing_db_group_and_invalid_arguments(tmp_path: Path, capsys):
    db = tmp_path / "missing.db"
    args = ["unknown", "suggest", "missing\x1b", "--db", str(db), "--json"]
    assert cli.main(args) == 1
    captured = capsys.readouterr()
    assert not captured.out and "database does not exist" in captured.err
    assert not db.exists()
    _retain(db, b"SRC=192.0.2.1\n", capsys)
    assert cli.main(args) == 1
    captured = capsys.readouterr()
    assert (
        not captured.out
        and "unknown group not found" in captured.err
        and "\x1b" not in captured.err
    )
    for invalid in (["unknown", "suggest"], args[:3], [*args, "--limit", "1"]):
        with pytest.raises(SystemExit) as error:
            cli.main(invalid)
        assert error.value.code == 2
        captured = capsys.readouterr()
        assert not captured.out and "error:" in captured.err
