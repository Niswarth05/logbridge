"""Stage 7B.2 supplemental experiments. Fixed, bounded and separate from 7B.1."""

import argparse
import json
import shutil
import socket
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter_ns, sleep
from unittest.mock import patch

from benchmarks.performance.__main__ import environment
from benchmarks.performance.metrics import check, files, percentiles, summary, timer
from benchmarks.performance.records import sample
from benchmarks.performance.writes import verify_rows
from logbridge.batching import BatchWriter
from logbridge.collector import _Inbox, collect_udp
from logbridge.parsers.registry import PARSERS, record_parser
from logbridge.storage import (
    _CREATE_EVENTS,
    connect_read_only,
    event_sha256,
    initialize_event_table,
    insert_events,
)
from logbridge.tcp_collector import collect_tcp

HOST = "127.0.0.1"


def legacy_write(db, items):
    """Isolate projection cost with the original three-column insert and digest."""
    db.executemany(
        "INSERT INTO events(event_id,event_json,sha256) VALUES (?,?,?)",
        ((eid, text, event_sha256(text)) for eid, text in items),
    )


def disk(path: Path, mode: str, size: int, n: int) -> dict:
    """Compare one change at a time with the same sample order and durability."""
    rows = [sample("mixed", i, 73) for i in range(n)]
    expected = {raw: (name, PARSERS[name].version) for raw, name in rows}
    parse = record_parser("auto")
    latencies = []
    with closing(
        sqlite3.connect(path, cached_statements=0 if mode == "uncached" else 128)
    ) as db:
        if mode == "wal":
            check(
                db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",),
                "WAL unavailable",
            )
        db.execute("PRAGMA foreign_keys=ON")
        check(db.execute("PRAGMA synchronous").fetchone()[0] >= 2, "FULL required")
        with db:
            db.execute("BEGIN IMMEDIATE")
            if mode == "legacy":
                db.execute(_CREATE_EVENTS)
            else:
                initialize_event_table(db)
        writer = BatchWriter(
            db, legacy_write if mode == "legacy" else insert_events, size, 10
        )

        def commit():
            then = perf_counter_ns()
            writer.flush()
            latencies.append(perf_counter_ns() - then)

        with timer(n) as out:
            for raw, _ in rows:
                event = parse(raw)
                writer.append((str(event.event_id), json.dumps(event.to_dict())))
                if not writer.wait(1):
                    commit()
            if writer:
                commit()
        verify_rows(db, expected)
        out["open_wal_bytes"] = files(path)["wal_bytes"]
    return out | files(path) | percentiles(latencies, "commit_")


def live(
    path: Path, protocol: str, rate: int, duration: int, burst: int, malformed: bool
) -> dict:
    """Time actual post-commit visibility, including the final drain in goodput."""
    check(
        protocol in ("udp", "tcp")
        and 1 <= rate <= 1250
        and 1 <= duration <= 10
        and 1 <= burst <= 100,
        "traffic limits",
    )
    n = rate * duration
    rows = dict(
        sample("malformed" if malformed and i % 10 == 9 else "mixed", i, 73)
        for i in range(n)
    )
    check(len(rows) == n, "unique sequences")
    sent = {}
    committed = {}
    latencies = []
    ready, stop = Event(), Event()
    endpoint = []

    def listening(host, port):
        endpoint.append((host, port))
        ready.set()

    admitted = {}
    offer = _Inbox.offer

    def observe_offer(inbox, message, **options):
        ok = offer(inbox, message, **options)
        raw = message.payload.decode()
        check(raw in rows and raw not in admitted, "unexpected or repeated sequence")
        admitted[raw] = ok
        return ok

    flush = BatchWriter.flush

    def observe(batch):
        then = perf_counter_ns()
        items = flush(batch)
        now = perf_counter_ns()
        latencies.append(now - then)
        for event, _ in items:
            check(event.raw_log not in committed, "duplicate delivery")
            committed[event.raw_log] = now
        return items

    tcp = protocol == "tcp"
    with (
        patch.object(_Inbox, "offer", observe_offer),
        patch.object(BatchWriter, "flush", observe),
        ThreadPoolExecutor(1) as pool,
    ):
        future = pool.submit(
            collect_tcp if tcp else collect_udp,
            path,
            stop.is_set,
            host=HOST,
            port=0,
            on_ready=listening,
        )
        try:
            check(ready.wait(5) and endpoint[0][0] == HOST, "loopback startup")
            with socket.socket(
                socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
            ) as client:
                client.settimeout(3)
                client.connect(endpoint[0])
                port = client.getsockname()[1]
                with timer(n) as out:
                    start = perf_counter_ns()
                    for i, raw in enumerate(rows):
                        if i % burst == 0:
                            delay = (
                                start + i * 10**9 // rate - perf_counter_ns()
                            ) / 1e9
                            if delay > 0:
                                sleep(delay)
                        data = raw.encode()
                        sent[raw] = perf_counter_ns()
                        if tcp:
                            client.sendall(data + b"\n")
                        else:
                            check(client.send(data) == len(data), "short send")
                    if tcp:
                        client.shutdown(socket.SHUT_WR)
                    sleep(max(0, duration - (perf_counter_ns() - start) / 1e9))
                    end = perf_counter_ns()
                    # Backpressure may leave complete sends in the socket. Wait for
                    # admission, as in 7B.1. Include this delay in measured goodput.
                    while len(admitted) < n and perf_counter_ns() - end < 5_000_000_000:
                        sleep(0.001)
                    stop.set()
                    stats = future.result(timeout=15)
                    finish = perf_counter_ns()
        finally:
            stop.set()
    expected = {
        raw: (rows[raw], PARSERS[rows[raw]].version)
        for raw, ok in admitted.items()
        if ok and rows[raw] != "malformed"
    }
    check(
        stats.received == len(admitted)
        and stats.pending == stats.failed_persistence == 0
        and stats.accepted == len(expected)
        and committed.keys() == expected.keys()
        and stats.dropped
        == stats.queue_dropped
        == sum(not ok for ok in admitted.values())
        and stats.rejected
        == sum(ok and rows[r] == "malformed" for r, ok in admitted.items()),
        "collector counters and individual deliveries",
    )
    check(not tcp or (stats.received == n and not stats.dropped), "incomplete TCP")
    with closing(connect_read_only(path)) as db:
        sid, accepted, status = db.execute(
            "SELECT session_id,accepted,status FROM collector_sessions"
        ).fetchone()
        check(accepted == len(expected) and status == "stopped", "session evidence")
        verify_rows(db, expected, peer=(protocol, port, sid))
    delivery = [timestamp - sent[raw] for raw, timestamp in committed.items()]
    return (
        out
        | asdict(stats)
        | percentiles(delivery, "delivery_")
        | percentiles(latencies, "commit_")
        | dict(
            sent=len(sent),
            unobserved=n - stats.received,
            drain_ms=(finish - end) / 1e6,
            committed_per_second=stats.accepted / out["seconds"],
        )
    )


def experiments(section: str):
    if section == "disk":
        for size in (1, 10, 25, 50, 100):
            yield f"indexed-{size}", disk, ("indexed", size)
        for mode in ("legacy", "uncached", "wal"):
            yield mode + "-25", disk, (mode, 25)
        yield "wal-1", disk, ("wal", 1)
    else:
        for transport in ("udp", "tcp"):
            for rate, duration, burst, malformed in (
                (10, 2, 1, True),
                (100, 2, 1, True),
                (500, 2, 1, True),
                (1000, 2, 1, True),
                (500, 10, 1, True),
                (500, 2, 100, True),
                (1250, 5, 1, False),
            ):
                yield (
                    f"{transport}-{rate}-{duration}-{burst}",
                    live,
                    (transport, rate, duration, burst, malformed),
                )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("section", choices=("disk", "live"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.output
    root.mkdir(parents=True, exist_ok=False)
    report = dict(environment=environment(root), cases={})
    blocked = set()
    for key, operation, params in experiments(args.section):
        print(key, flush=True)
        if operation is live and params[0] in blocked and params[1] > 500:
            report["cases"][key] = {"skipped": "previous saturation"}
            continue
        runs = []
        for i in range(4):
            check(shutil.disk_usage(root).free > 1024**3, "disk reserve")
            with TemporaryDirectory(dir=root) as tmp:
                db = Path(tmp) / "test.db"
                if operation is disk:
                    metrics = disk(db, *params, 1000 if i else 100)
                else:
                    metrics = (
                        live(db, *params) if i else live(db, params[0], 100, 1, 1, True)
                    )
                if i:
                    runs.append(metrics)
        stats = summary(runs)
        if operation is live and (
            stats["dropped"]["median"] or stats["unobserved"]["median"]
        ):
            blocked.add(params[0])
        report["cases"][key] = dict(runs=runs, summary=stats)
        (root / "results.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
