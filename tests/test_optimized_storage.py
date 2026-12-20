"""Synthetic atomicity, historical compatibility and indexed query checks."""

import json
import sqlite3
from contextlib import closing
from datetime import timedelta
from hashlib import sha256

import pytest
from benchmarks.performance.records import EPOCH, sample

from logbridge import batching
from logbridge.batching import BatchWriter
from logbridge.cli import main
from logbridge.event_index import indexed
from logbridge.search import (
    EventQuery,
    _select_page,
    _where,
    count_events,
    search_events,
    search_page,
)
from logbridge.statistics import event_statistics
from logbridge.storage import insert_events, open_event_database, verify_event
from logbridge.unknown_storage import RetentionPolicy, UnknownStore


def test_first_deadline_is_fixed_and_no_write_lock_before_flush(tmp_path, monkeypatch):
    clock = [10.0]
    monkeypatch.setattr(batching, "monotonic", lambda: clock[0])
    path = tmp_path / "events.db"
    with open_event_database(path) as db, closing(sqlite3.connect(path)) as other:
        batch = BatchWriter(db, insert_events, 3, 10)
        batch.append(("one", "{}"))
        clock[0] += 0.009
        batch.append(("two", "{}"))
        assert batch.wait(5) == pytest.approx(0.001)
        assert not db.in_transaction
        other.execute("BEGIN IMMEDIATE")
        assert other.execute("SELECT COUNT(*) FROM events").fetchone() == (0,)
        db.execute("PRAGMA busy_timeout=20")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            batch.flush()
        other.rollback()
        assert len(batch) == 2 and not db.in_transaction
        clock[0] += 0.002
        assert batch.wait(5) == 0
        assert len(batch.flush()) == 2
        assert other.execute("SELECT COUNT(*) FROM events").fetchone() == (2,)
        assert not batch.flush()
        assert verify_event(path, "one") == "verified"


@pytest.mark.parametrize(
    "size,interval", [(0, 10), (101, 1), (True, 5), (1, 0), (1, 1001), (1, 1.5)]
)
def test_bad_windows(size, interval):
    with pytest.raises(ValueError):
        batching.validate_window(size, interval)


def test_failed_cli_batch_emits_only_earlier_commits(tmp_path, capsys):
    log = tmp_path / "synthetic.txt"
    lines = [sample("mixed", i, 73)[0] for i in range(5)]
    log.write_text("\n".join(lines))
    path = tmp_path / "events.db"
    with open_event_database(path) as db:
        db.execute("""CREATE TRIGGER fail_fourth BEFORE INSERT ON events
                   WHEN (SELECT count(*) FROM events)=3
                   BEGIN SELECT RAISE(ABORT,'synthetic failure'); END""")
    args = [
        "parse",
        str(log),
        "--parser",
        "auto",
        "--db",
        str(path),
        "--batch-size",
        "2",
        "--flush-ms",
        "1000",
    ]
    assert main(args) == 1
    captured = capsys.readouterr()
    assert "storage error" in captured.err
    output = captured.out.splitlines()
    assert [json.loads(row)["raw_log"] for row in output] == [
        s + "\n" for s in lines[:2]
    ]
    with open_event_database(path) as db:
        assert db.execute(
            "SELECT event_json FROM events ORDER BY rowid"
        ).fetchall() == [(x,) for x in output]
        assert indexed(db)
        db.execute("DROP TRIGGER fail_fourth")
    log.write_text(lines[-1])
    assert main(args) == 0
    last = json.loads(capsys.readouterr().out)
    assert verify_event(path, last["event_id"]) == "verified"
    assert event_statistics(path)["total_events"] == 3


def test_sqlite_full_rolls_back_data_projection_and_digest(tmp_path):
    path = tmp_path / "full.db"
    with open_event_database(path) as db:
        pages = db.execute("PRAGMA page_count").fetchone()[0]
        db.execute(f"PRAGMA max_page_count={pages + 1}")
        batch = BatchWriter(db, insert_events, 2, 10)
        batch.append(("one", "{}"))
        batch.append(("two", json.dumps({"raw_log": "x" * 100000})))
        with pytest.raises(sqlite3.OperationalError) as exc:
            batch.flush()
        assert exc.value.sqlite_errorcode == sqlite3.SQLITE_FULL
        assert not db.in_transaction
        assert indexed(db) and db.execute("SELECT COUNT(*) FROM events").fetchone() == (
            0,
        )
    with open_event_database(path) as db, db:
        insert_events(db, [("one", "{}")])
    assert verify_event(path, "one") == "verified"


def test_original_json_and_legacy_snapshot_fallback(tmp_path):
    path = tmp_path / "legacy.db"
    rows = []
    for i, stamp in enumerate(
        [
            "2026-01-01T01:00:00+01:00",
            "2026-01-01T00:00:00.000001Z",
            None,
            "bad",
            "2026-01-01T00:00Z",
        ]
    ):
        text = json.dumps(
            dict(
                normalized_timestamp=stamp,
                parser_id="old",
                source_ip="192.0.2.1",
                http_status=403,
                destination_ip="2001:db8::1",
                action="block",
                event_type="firewall",
                validation_warnings=["synthetic"] if i == 1 else [],
            ),
            indent=1,
        )
        rows.append(
            (str(i), text, None if i == 2 else sha256(text.encode()).hexdigest())
        )
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "CREATE TABLE events(event_id TEXT PRIMARY KEY,event_json TEXT,sha256 TEXT)"
        )
        db.executemany("INSERT INTO events VALUES (?,?,?)", rows)
    before = path.read_bytes()
    queries = [
        EventQuery(),
        EventQuery(until="2026-01-01T00:00Z"),
        EventQuery(since="2026-01-01T00:00:00.000001Z"),
        EventQuery(parser="old", offset=1, limit=2),
        EventQuery(destination_ip="2001:db8::1", has_warnings=True),
        EventQuery(source_ip="192.0.2.1", action="block", http_status=403),
    ]
    reference = [search_page(path, q) for q in queries]
    stats = event_statistics(path)
    assert path.read_bytes() == before
    with open_event_database(path) as db:
        assert indexed(db)
        assert db.execute("SELECT * FROM events ORDER BY rowid").fetchall() == rows
    before = path.read_bytes()
    assert event_statistics(path) == stats
    for query, (page, count) in zip(queries, reference, strict=True):
        assert search_page(path, query) == (page, count)
        assert (
            list(search_events(path, query)) == page
            and count_events(path, query) == count
        )
    assert (
        verify_event(path, "0") == "verified"
        and verify_event(path, "2") == "missing_digest"
    )
    assert path.read_bytes() == before
    # A previous writer can still use the original schema and no connection UDF.
    with closing(sqlite3.connect(path)) as old, old:
        old.execute("UPDATE events SET event_json='{}' WHERE event_id='0'")
        old.execute("INSERT INTO events VALUES ('new','{}',NULL)")
        assert not indexed(old)
    assert event_statistics(path)["blocked_firewall_events"] == 4
    assert count_events(path, EventQuery(parser="old")) == 4
    assert verify_event(path, "0") == "mismatch"
    with open_event_database(path) as db:
        assert indexed(db)
    assert verify_event(path, "0") == "mismatch"
    assert event_statistics(path)["total_events"] == 6


@pytest.mark.parametrize(
    "query,name",
    [
        (EventQuery(), "time"),
        (EventQuery(parser="ufw"), "parser_id"),
        (EventQuery(source_ip="192.0.2.1"), "source_ip"),
        (EventQuery(http_status=403), "http_status"),
        (EventQuery(since="2026-01-01T00:00Z"), "time"),
    ],
)
def test_production_query_plans(tmp_path, query, name):
    with open_event_database(tmp_path / "events.db") as db:
        sql = []
        db.set_trace_callback(sql.append)
        list(_select_page(db, query, *_where(db, query, True), True))
        db.set_trace_callback(None)
        plan = " ".join(row[-1] for row in db.execute("EXPLAIN QUERY PLAN " + sql[-1]))
        assert "event_by_" + name in plan and "TEMP B-TREE" not in plan


def test_interleaved_retention_cache_matches_uncached_reference():
    def replay(clear):
        with closing(sqlite3.connect(":memory:")) as db:
            store = UnknownStore(db, RetentionPolicy(strategy="representative"))
            for i in range(400):
                if clear:
                    store._profiles.clear()
                raw = f"LAB field{i % 4}={i} code={i % 7}".encode()
                store.retain(
                    raw,
                    received_at=EPOCH + timedelta(seconds=i),
                    line_number=i + 1,
                    source_type="file",
                )
                assert len(store._profiles) <= 256
            return db.execute(
                "SELECT group_id,line_number,sha256 FROM unknown_samples ORDER BY line_number"
            ).fetchall(), db.execute("SELECT * FROM unknown_retention").fetchall()

    assert replay(False) == replay(True)


def test_prefix_shortlist_preserves_nested_ambiguity_partial_and_overrides():
    from dataclasses import replace
    from functools import partial

    from benchmarks.performance.records import DEFINITION, FIREWALL

    from logbridge.parsers import ParseError
    from logbridge.parsers.declarative import DeclarativeParser
    from logbridge.parsers.registry import (
        PARSERS,
        UnrecognizedFormat,
        load_custom_definition,
        record_parser,
    )

    spec = load_custom_definition(DEFINITION)
    candidates = {
        prefix: partial(
            DeclarativeParser, replace(spec, prefix=prefix, parser_id=f"p{i}")
        )
        for i, prefix in enumerate(["S", "SYN", "SYN-FW|", "UNRELATED"])
    }
    for entries in (candidates, dict(reversed(candidates.items()))):
        run = record_parser("auto", PARSERS | entries)
        with pytest.raises(ParseError, match="ambiguous format: p0, p1, p2"):
            run(FIREWALL)
        with pytest.raises(ParseError) as partial_error:
            run('192.0.2.1 - - [05/Dec/2026:16:04:56 +0530] "truncated')
        assert not isinstance(partial_error.value, UnrecognizedFormat)
        with pytest.raises(UnrecognizedFormat):
            run("synthetic unknown")

    class DifferentDetector(DeclarativeParser):
        def detect(self, raw_log):
            return True

    run = record_parser(
        "auto", PARSERS | {"alternate": partial(DifferentDetector, spec)}
    )
    with pytest.raises(ParseError, match="ambiguous"):
        run(sample("ufw", 1, 73)[0])


def test_sqlite_replacement_of_existing_id_invalidates_both_projections(tmp_path):
    path = tmp_path / "replaced.db"
    with open_event_database(path) as db, db:
        insert_events(db, [("a", '{"action":"block"}'), ("b", "{}")])
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE OR REPLACE events SET event_id='b' WHERE event_id='a'")
        assert not indexed(db)
    assert count_events(path, EventQuery(action="block")) == 1


def test_silent_skip_cannot_be_acknowledged_as_a_batch(tmp_path):
    with open_event_database(tmp_path / "events.db") as db:
        db.execute("""CREATE TRIGGER skip BEFORE INSERT ON events WHEN NEW.event_id='b'
                    BEGIN SELECT RAISE(IGNORE); END""")
        writer = BatchWriter(db, insert_events, 2, 10)
        for key in ("a", "b"):
            writer.append((key, "{}"))
        with pytest.raises(sqlite3.IntegrityError):
            writer.flush()
        assert db.execute("SELECT COUNT(*) FROM events").fetchone() == (0,)
        assert indexed(db)
