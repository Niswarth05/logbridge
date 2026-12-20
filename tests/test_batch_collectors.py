"""Probe actual loopback writers at commit, rollback, signal and process death."""

import json
import signal
import socket
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from queue import Queue
from select import select
from threading import Event

import pytest
from benchmarks.performance.records import sample

from logbridge import collector, tcp_collector
from logbridge.collection_queries import collection_stats, list_sessions
from logbridge.collector_storage import open_udp_database
from logbridge.event_index import indexed
from logbridge.statistics import event_statistics
from logbridge.storage import verify_event
from test_collector import _running_collector, _wait_for_events


def send(transport, address, rows):
    if transport == "tcp":
        with socket.create_connection(address, timeout=5) as client:
            client.sendall(b"".join(row + b"\n" for row in rows))
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            for row in rows:
                client.sendto(row, address)


@pytest.mark.parametrize("transport", ["udp", "tcp"])
@pytest.mark.parametrize("fail", [False, True])
def test_batch_is_invisible_until_commit_and_rolls_back_all_links(
    tmp_path, monkeypatch, transport, fail
):
    path = tmp_path / "events.db"
    entered, resume, stop = Event(), Event(), Event()
    ready = Queue()
    module = collector if transport == "udp" else tcp_collector
    method = "save_" + transport + "_event"
    save = getattr(module, method)
    count = 0

    def intercept(db, event, **kwargs):
        nonlocal count
        save(db, event, **kwargs)
        count += 1
        if count == 3:
            entered.set()
            assert resume.wait(5)
            if fail:
                raise sqlite3.OperationalError("simulated I/O failure")

    monkeypatch.setattr(module, method, intercept)
    rows = [sample("mixed", i, 73)[0].encode() for i in range(3)]
    run = module.collect_udp if transport == "udp" else module.collect_tcp
    with ThreadPoolExecutor(1) as pool:
        result = pool.submit(
            run,
            path,
            stop.is_set,
            port=0,
            batch_size=3,
            flush_ms=1000,
            on_ready=lambda *addr: ready.put(addr),
        )
        try:
            send(transport, ready.get(timeout=5), rows)
            assert entered.wait(5)
            assert event_statistics(path)["total_events"] == 0
            assert collection_stats(path)["accepted"] == 0
        finally:
            stop.set()
            resume.set()
        if fail:
            with pytest.raises(collector.CollectorError) as error:
                result.result(timeout=10)
            stats = error.value.stats
        else:
            stats = result.result(timeout=10)
    committed = 0 if fail else 3
    assert stats.accepted == committed
    assert stats.failed_persistence == stats.dropped == 3 - committed
    assert stats.pending == stats.queue_dropped == 0
    session = list_sessions(path, 1, 0)[0][0]
    assert session["failed_persistence"] == stats.failed_persistence
    assert collection_stats(path)["pending"] == 0
    assert session["status"] == ("failed" if fail else "stopped")
    with closing(sqlite3.connect(path)) as db:
        assert indexed(db)
        for table in (
            "events",
            "event_search",
            transport + "_event_provenance",
            "collection_event_sessions",
        ):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (
                committed,
            )
        for (eid,) in db.execute("SELECT event_id FROM events"):
            assert verify_event(path, eid) == "verified"


@pytest.mark.parametrize(
    "transport,signum", [("udp", signal.SIGINT), ("tcp", signal.SIGTERM)]
)
def test_signal_flushes_incomplete_batch_under_contention(tmp_path, transport, signum):
    path = tmp_path / "events.db"
    # Announce from the writer after it stages the last item. No sleeps or
    # assumptions about the relative scheduling of sender and receiver.
    script = """
from logbridge.batching import BatchWriter
from logbridge.cli import main
add=BatchWriter.append
def observe(self,item):
    add(self,item)
    if len(self)==3:
        print("staged",flush=True)
BatchWriter.append=observe
raise SystemExit(main())
"""
    with subprocess.Popen(
        [
            sys.executable,
            "-c",
            script,
            "collect",
            "--transport",
            transport,
            "--port",
            "0",
            "--db",
            str(path),
            "--batch-size",
            "25",
            "--flush-ms",
            "1000",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            assert select([process.stderr], [], [], 8)[0]
            port = int(process.stderr.readline().rsplit(":", 1)[-1])
            with closing(sqlite3.connect(path)) as lock:
                lock.execute("BEGIN IMMEDIATE")
                send(
                    transport,
                    ("127.0.0.1", port),
                    [sample("mixed", i, 45)[0].encode() for i in range(3)],
                )
                assert (
                    select([process.stdout], [], [], 5)[0]
                    and process.stdout.readline().strip() == "staged"
                )
                process.send_signal(signum)
                assert lock.execute("SELECT count(*) FROM events").fetchone() == (0,)
                lock.rollback()
            _, stderr = process.communicate(timeout=10)
            assert process.returncode == 0 and "accepted=3" in stderr
        finally:
            if process.poll() is None:
                process.kill()
    assert event_statistics(path)["total_events"] == 3
    assert collection_stats(path)["accepted"] == 3


def test_process_death_mid_batch_recovery_and_restart(tmp_path):
    path = tmp_path / "recover.db"
    script = """
from logbridge import collector
from logbridge.cli import main
from time import sleep
save=collector.save_udp_event
calls=0
def pause(db,event,**kwargs):
    global calls
    save(db,event,**kwargs)
    calls+=1
    if calls==3:
        print("inside second transaction",flush=True)
        sleep(30)
collector.save_udp_event=pause
raise SystemExit(main())
"""
    with subprocess.Popen(
        [
            sys.executable,
            "-c",
            script,
            "collect",
            "--db",
            str(path),
            "--port",
            "0",
            "--batch-size",
            "2",
            "--flush-ms",
            "1000",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            assert select([process.stderr], [], [], 8)[0]
            port = int(process.stderr.readline().rsplit(":", 1)[-1])
            rows = [sample("mixed", i, 17)[0].encode() for i in range(4)]
            send("udp", ("127.0.0.1", port), rows)
            assert select([process.stdout], [], [], 5)[0]
            assert process.stdout.readline().strip() == "inside second transaction"
        finally:
            process.kill()
            process.wait(timeout=5)
    with open_udp_database(path) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        assert indexed(db)
        saved = db.execute("""SELECT event_id,event_json,payload FROM events
            JOIN udp_event_provenance USING(event_id) JOIN collection_event_sessions USING(event_id)
            ORDER BY events.rowid""").fetchall()
        assert [r[2] for r in saved] == rows[:2]
        for eid, text, raw in saved:
            assert json.loads(text)["raw_log"].encode() == raw
            assert verify_event(path, eid) == "verified"
    assert collection_stats(path)["accepted"] == 2
    with _running_collector(path) as (address, stop, result):
        send("udp", address, rows[2:])
        _wait_for_events(path, 4)
        stop.set()
        assert result.result(timeout=5).accepted == 2
    assert collection_stats(path)["accepted"] == 4


@pytest.mark.parametrize("transport", ["tcp", "udp"])
def test_post_commit_probe_reconciles_every_admission(tmp_path, transport):
    from benchmarks.optimization import live

    result = live(tmp_path / "live.db", transport, 10, 1, 10, True)
    assert result["accepted"] == result["delivery_observations"] == 9
    assert result["rejected"] == 1
    assert result["dropped"] == result["unobserved"] == 0
    assert 1 <= result["commit_observations"] <= 9
