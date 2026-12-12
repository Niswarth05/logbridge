"""File ingestion, storage and read-only inspection of synthetic unknowns."""

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from uuid import UUID

import pytest

from logbridge import cli
from logbridge.records import MAX_RECORD_BYTES
from logbridge.storage import (
    connect_read_only,
    insert_event,
    load_event_with_digest,
    open_event_database,
    verify_event,
)
from logbridge.unknown_storage import RetentionPolicy, UnknownStore, inspect_unknown

SAMPLES = Path(__file__).resolve().parents[1] / "datasets" / "samples"
LAB = SAMPLES / "declarative"
DEFINITIONS = LAB / "definitions"


def _ingest(db: Path, source: Path, *extra: str) -> int:
    return cli.main(
        [
            "parse",
            str(source),
            "--parser",
            "auto",
            "--db",
            str(db),
            "--retain-unknown",
            *extra,
        ]
    )


def _page(capsys: pytest.CaptureFixture[str], db: Path, *args: str) -> dict:
    assert cli.main(["unknown", *args, "--db", str(db)]) == 0
    result = capsys.readouterr()
    assert not result.err
    return json.loads(result.out)


def test_unknown_pages_and_exact_file_evidence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "events.sqlite3"
    source = SAMPLES / "unknown.txt"
    raw = source.read_bytes().splitlines(keepends=True)
    before = datetime.now(UTC)
    assert _ingest(db, source) == 1
    result = capsys.readouterr()
    assert not result.out
    assert result.err.splitlines() == [
        f"logbridge: {source}:{number}: unrecognized format" for number in range(1, 5)
    ]
    snapshot = db.read_bytes()
    all_groups = _page(capsys, db, "list")
    assert "SYN-OBS" not in json.dumps(all_groups)
    assert "unknown.txt" not in json.dumps(all_groups)
    assert "192.0.2.14" not in json.dumps(all_groups)
    assert all_groups["total"] == 3
    assert all_groups["retention"]["observations"] == 4
    assert all_groups["retention"]["evicted_samples"] == 0
    groups = all_groups["groups"]
    assert sorted(g["occurrences"] for g in groups) == [1, 1, 2]
    for offset, group in enumerate(groups):
        page = _page(capsys, db, "list", "--limit", "1", "--offset", str(offset))
        assert page["groups"] == [group] and page["total"] == 3
    assert _page(capsys, db, "list", "--offset", "3")["groups"] == []
    (group,) = [g for g in groups if g["occurrences"] == 2]
    group_id = group["group_id"]
    assert group_id == f"v1-{group['fingerprint']}"
    assert group["fingerprint_version"] == 1
    details = _page(capsys, db, "show", group_id)
    assert details["group"] == group
    assert details["total"] == group["retained_samples"] == 2
    samples = details["samples"]
    assert group["last_seen"] == samples[0]["received_at"]
    assert group["first_seen"] == samples[-1]["received_at"]
    assert {s["line_number"] for s in samples} == {1, 2}
    assert len({UUID(s["sample_id"]) for s in samples}) == 2
    for offset, sample in enumerate(samples):
        one = _page(
            capsys, db, "show", group_id, "--limit", "1", "--offset", str(offset)
        )
        assert one["samples"] == [sample] and one["total"] == 2
        record = raw[sample["line_number"] - 1]
        assert sample["filename"] == source.name
        assert sample["source_type"] == "file"
        assert sample["raw_record"].encode() == record
        assert sample["sha256"] == sha256(record).hexdigest()
        assert sample["reason"] == "unrecognized format"
        assert sample["group_id"] == group_id
        assert sample["fingerprint_version"] == 1
        assert sample["sender_ip"] is sample["sender_port"] is None
        assert sample["session_id"] is sample["transport"] is None
        observed = datetime.fromisoformat(sample["received_at"])
        assert observed.utcoffset() == timedelta()
        assert before <= observed <= datetime.now(UTC)
    assert db.read_bytes() == snapshot
    with closing(connect_read_only(db)) as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone() == (0,)
        rows = connection.execute(
            "SELECT raw_record FROM unknown_samples ORDER BY line_number"
        )
        assert [row[0] for row in rows] == raw


def test_only_valid_zero_match_lines_enter_discovery(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "records.sqlite3"
    source = tmp_path / "synthetic.txt"
    known = b"[UFW BLOCK] SRC=192.0.2.10\n"
    valid = "SYN-SAMPLE|café|1\r\n".encode()
    source.write_bytes(
        b"[UFW ALLOW] truncated\n"
        b"SYN-FW|2026-11-05T01:02:03Z|DENY|bad-ip\n"
        b"\xffsecret\n\n\t  \r\ncontrol\x00private\nembedded\rbreak\n"
        + "embedded\u2028break\n".encode()
        + b"x" * (MAX_RECORD_BYTES * 2)
        + b"\n"
        + valid
        + known
        + valid.rstrip()
    )
    assert _ingest(db, source, "--parser-dir", str(DEFINITIONS)) == 1
    result = capsys.readouterr()
    assert "truncated" not in result.err and "secret" not in result.err
    assert "private" not in result.err and "SYN-" not in result.err
    assert ":1: UFW record has no packet" in result.err
    assert ":2: Required field client" in result.err
    assert ":3: record is not valid UTF-8" in result.err
    assert ":9: record exceeds 65536 bytes" in result.err
    assert (
        ":10: unrecognized format" in result.err
        and ":12: unrecognized format" in result.err
    )
    assert json.loads(result.out)["raw_log"].encode() == known
    (group,) = inspect_unknown(db)["groups"]
    assert group["occurrences"] == 2
    samples = inspect_unknown(db, group["group_id"])["samples"]
    assert {s["line_number"]: s["raw_record"].encode() for s in samples} == {
        10: valid,
        12: valid.rstrip(),
    }


def test_truncated_known_formats_keep_original_diagnostics_but_are_not_discovered(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "partial.sqlite3"
    source = tmp_path / "attempts.txt"
    source.write_bytes(
        (SAMPLES / "nginx.log").read_bytes().splitlines()[0][:-1]
        + b"\nDec  5 10:35:00 gateway.example sshd[12]: Failed password for synthetic from\n"
        + b"sshd-session[4]: Accepted publickey for synthetic\n"
        + b"synthetic-unknown ip=192.0.2.4\n"
    )
    assert cli.main(["parse", str(source), "--parser", "auto"]) == 1
    normal = capsys.readouterr()
    assert _ingest(db, source) == 1
    assert capsys.readouterr() == normal
    page = inspect_unknown(db)
    assert page["retention"]["observations"] == 1
    assert (
        inspect_unknown(db, page["groups"][0]["group_id"])["samples"][0]["line_number"]
        == 4
    )


def test_ambiguous_and_matched_failures_are_never_unknown(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "ambiguous.sqlite3"
    source = tmp_path / "synthetic.txt"
    source.write_bytes((LAB / "firewall.txt").read_bytes())
    for name in ("alpha", "beta"):
        config = json.loads((DEFINITIONS / "lab-firewall.json").read_text())
        config["parser_id"] = name
        (tmp_path / f"{name}.json").write_text(json.dumps(config))
    assert _ingest(db, source, "--parser-dir", str(tmp_path)) == 1
    assert "ambiguous format: alpha, beta" in capsys.readouterr().err

    class FailingParser:
        def detect(self, raw: str) -> bool:
            return True

        def parse(self, raw: str) -> None:
            # Identical diagnostic text is not a zero-match decision.
            raise cli.ParseError("unrecognized format")

    monkeypatch.setattr(cli, "_PARSERS", {"fails": FailingParser})
    assert _ingest(db, source) == 1
    assert "unrecognized format" in capsys.readouterr().err
    assert inspect_unknown(db)["retention"]["observations"] == 0


def test_reingestion_with_approved_definition_keeps_evidence_and_digests(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db = tmp_path / "discovery.sqlite3"
    source = LAB / "firewall.txt"
    with open_event_database(db) as connection:
        insert_event(connection, "historical", '{ "raw_log" : "synthetic" }')
    historical = load_event_with_digest(db, "historical")
    for count in (1, 2):
        assert _ingest(db, source) == 1
        assert not capsys.readouterr().out
        (group,) = inspect_unknown(db)["groups"]
        assert group["retained_samples"] == group["occurrences"] == count
    before = inspect_unknown(db, group["group_id"])
    assert len({s["sample_id"] for s in before["samples"]}) == 2
    assert _ingest(db, source, "--parser-dir", str(DEFINITIONS)) == 0
    result = capsys.readouterr()
    assert not result.err
    event = json.loads(result.out)
    assert event["parser_id"] == "lab-firewall" and event["action"] == "block"
    assert event["destination_port"] == 443
    assert cli.main(["search", "--db", str(db), "--parser", "lab-firewall"]) == 0
    assert capsys.readouterr().out == result.out
    assert verify_event(db, event["event_id"]) == "verified"
    assert inspect_unknown(db, group["group_id"]) == before
    assert load_event_with_digest(db, "historical") == historical
    assert verify_event(db, "historical") == "verified"


def test_no_retention_unless_requested_and_legacy_reads_do_not_migrate(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db = tmp_path / "events.sqlite3"
    with closing(sqlite3.connect(db)) as legacy, legacy:
        legacy.execute(
            "CREATE TABLE events(event_id TEXT PRIMARY KEY, event_json TEXT)"
        )
        legacy.execute("INSERT INTO events VALUES ('old', '{}')")
    original = db.read_bytes()
    assert _page(capsys, db, "list")["groups"] == []
    assert cli.main(["unknown", "show", "' OR 1=1 --", "--db", str(db)]) == 1
    result = capsys.readouterr()
    assert "not found" in result.err and not result.out
    assert db.read_bytes() == original

    assert (
        cli.main(
            ["parse", str(SAMPLES / "mixed.log"), "--parser", "auto", "--db", str(db)]
        )
        == 1
    )
    normal = capsys.readouterr()
    with closing(connect_read_only(db)) as connection:
        assert not connection.execute(
            "SELECT 1 FROM sqlite_schema WHERE name LIKE 'unknown_%'"
        ).fetchall()
    assert _ingest(db, SAMPLES / "mixed.log") == 1
    retained = capsys.readouterr()
    assert normal.err == retained.err
    assert len(retained.out.splitlines()) == len(normal.out.splitlines()) == 4
    assert inspect_unknown(db)["retention"]["observations"] == 1
    assert load_event_with_digest(db, "old") == ("{}", None)
    assert verify_event(db, "old") == "missing_digest"


@pytest.mark.parametrize(
    "args",
    [
        ["parse", "file", "--parser", "auto", "--retain-unknown"],
        ["parse", "file", "--parser", "ssh", "--retain-unknown", "--db", "db"],
        ["collect", "--parser", "ufw", "--retain-unknown", "--db", "db"],
        ["collect", "--unknown-max-groups", "1", "--db", "db"],
        [
            "parse",
            "file",
            "--parser",
            "auto",
            "--retain-unknown",
            "--db",
            "db",
            "--unknown-max-groups",
            "0",
        ],
        ["collect", "--retain-unknown", "--db", "db", "--unknown-max-groups", "257"],
        [
            "collect",
            "--retain-unknown",
            "--db",
            "db",
            "--unknown-samples-per-group",
            "17",
        ],
        ["unknown", "show", "id", "--db", "db", "--limit", "0"],
        ["unknown", "list", "--db", "db", "--limit", "101"],
        ["unknown", "list", "--db", "db", "--offset", "-1"],
        ["unknown", "list", "--db", "db", "--offset", str(2**63)],
    ],
)
def test_invalid_usage_never_opens_database(
    args: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == 2 and not (tmp_path / "db").exists()


@pytest.mark.parametrize("args", [["list"], ["show", "missing"]])
def test_missing_database_is_not_created(
    args: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "missing.db"
    assert cli.main(["unknown", *args, "--db", str(db)]) == 1
    result = capsys.readouterr()
    assert "database does not exist" in result.err and not result.out
    assert not db.exists()


def test_limits_evict_oldest_and_account_for_all_observations(tmp_path: Path) -> None:
    db = tmp_path / "limits.sqlite"
    start = datetime(2026, 1, 1, tzinfo=UTC)
    with open_event_database(db) as connection:
        store = UnknownStore(
            connection, RetentionPolicy(max_groups=2, samples_per_group=2)
        )

        def observe(raw: bytes, second: int) -> None:
            store.retain(
                raw, received_at=start + timedelta(seconds=second), source_type="file"
            )

        observe(b"key=first", 1)
        observe(b"key=third", 3)
        observe(b"key=second", 2)
        (group,) = inspect_unknown(db)["groups"]
        key = group["group_id"]
        assert group["first_seen"] == start.replace(second=1).isoformat(
            timespec="microseconds"
        )
        assert group["last_seen"] == start.replace(second=3).isoformat(
            timespec="microseconds"
        )
        assert group["occurrences"] == 3 and group["retained_samples"] == 2
        assert [s["raw_record"] for s in inspect_unknown(db, key)["samples"]] == [
            "key=third",
            "key=second",
        ]
        observe(b"other=1", 4)
        observe(b"different|1", 5)
        assert inspect_unknown(db, key) is None
        observe(b"key=return", 6)
        assert inspect_unknown(db, key)["group"]["occurrences"] == 1
        page = inspect_unknown(db)
        assert page["total"] == 2
        assert page["retention"] == {
            "observations": 6,
            "retained_samples": 2,
            "evicted_samples": 4,
            "evicted_groups": 2,
            "max_groups": 2,
            "samples_per_group": 2,
        }


def test_tighter_limits_apply_across_existing_groups(tmp_path: Path) -> None:
    db = tmp_path / "limits.sqlite"
    source = tmp_path / "sample.txt"
    source.write_text("a=1\na=2\nb=1\nb=2\nc=1\nc=2\n")
    assert _ingest(db, source) == 1
    source.write_text("c=3\n")
    assert (
        _ingest(
            db, source, "--unknown-max-groups", "2", "--unknown-samples-per-group", "1"
        )
        == 1
    )
    page = inspect_unknown(db)
    assert [g["retained_samples"] for g in page["groups"]] == [1, 1]
    assert page["retention"]["evicted_samples"] == 5
    assert page["retention"]["evicted_groups"] == 1


def test_failed_write_rolls_back_eviction_and_recovers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "rollback.sqlite3"
    source = tmp_path / "sample.txt"
    source.write_text("initial=42\n")
    limits = ("--unknown-max-groups", "1")
    assert _ingest(db, source, *limits) == 1
    capsys.readouterr()
    snapshot = inspect_unknown(db)
    group_id = snapshot["groups"][0]["group_id"]
    samples = inspect_unknown(db, group_id)
    with closing(sqlite3.connect(db)) as connection, connection:
        connection.execute("""CREATE TRIGGER abort_accounting BEFORE UPDATE ON unknown_retention
                               BEGIN SELECT RAISE(ABORT, 'synthetic=private'); END""")
    source.write_text("synthetic=private\n")
    assert _ingest(db, source, *limits) == 1
    result = capsys.readouterr()
    assert "storage error" in result.err and "private" not in result.err
    assert ":1: unrecognized format" in result.err
    assert inspect_unknown(db) == snapshot
    assert inspect_unknown(db, group_id) == samples
    with closing(sqlite3.connect(db)) as connection, connection:
        connection.execute("DROP TRIGGER abort_accounting")
    assert _ingest(db, source, *limits) == 1
    assert "unrecognized format" in capsys.readouterr().err
    assert inspect_unknown(db, group_id) is None
    assert inspect_unknown(db)["retention"]["observations"] == 2
