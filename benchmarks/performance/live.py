"""Single paced loopback sender, instrumenting only the benchmark subprocess."""

import socket
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter_ns, sleep
from unittest.mock import patch

from logbridge import collector as udp
from logbridge import tcp_collector as tcp
from logbridge.parsers.registry import PARSERS
from logbridge.storage import connect_read_only

from .metrics import check, files, percentiles, timer
from .records import sample
from .writes import verify_rows

HOST = "127.0.0.1"


def run_stream(path: Path, kind: str, rate: int, n: int, seed: int) -> dict:
    """Reconcile send, offer, enqueue and return-from-commit for every sequence."""
    check(
        kind in ("tcp", "udp") and 1 <= rate <= 1000 and 1 <= n <= 30000,
        "traffic bounds",
    )
    stream = dict(
        sample("malformed" if i % 10 == 9 else "mixed", i, seed) for i in range(n)
    )
    check(len(stream) == n, "sequence collision")
    listener = tcp if kind == "tcp" else udp
    run = listener.collect_tcp if kind == "tcp" else listener.collect_udp
    save_name = f"save_{kind}_event"
    save = getattr(listener, save_name)
    offer = udp._Inbox.offer
    sent = {}
    observed = {}
    committed = {}
    depths = []
    stop, ready = Event(), Event()
    endpoint = []

    def listening(host, port):
        endpoint.append((host, port))
        ready.set()

    def record_offer(inbox, message, **options):
        ok = offer(inbox, message, **options)
        raw = message.payload.decode()
        check(raw not in observed, "duplicate received sequence")
        depths.append(inbox.queue.qsize())
        observed[raw] = ok
        return ok

    def record_commit(connection, event, **metadata):
        save(connection, event, **metadata)
        committed[event.raw_log] = perf_counter_ns()

    typ = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
    with (
        patch.object(listener, save_name, record_commit),
        patch.object(udp._Inbox, "offer", record_offer),
        ThreadPoolExecutor(1) as pool,
    ):
        future = pool.submit(
            run, path, stop.is_set, host=HOST, port=0, on_ready=listening
        )
        try:
            check(ready.wait(5) and endpoint[0][0] == HOST, "loopback startup")
            with socket.socket(socket.AF_INET, typ) as client:
                client.settimeout(3)
                client.connect(endpoint[0])
                port = client.getsockname()[1]
                with timer(n) as result:
                    start = perf_counter_ns()
                    for i, raw in enumerate(stream):
                        due = start + i * 10**9 // rate
                        if due > perf_counter_ns():
                            sleep(max(0, (due - perf_counter_ns()) / 1e9))
                        data = raw.encode()
                        sent[raw] = perf_counter_ns()
                        if kind == "tcp":
                            client.sendall(data + b"\n")
                        else:
                            check(client.send(data) == len(data), "incomplete datagram")
                    if kind == "tcp":
                        client.shutdown(socket.SHUT_WR)
                    sleep(max(0, n / rate - (perf_counter_ns() - start) / 1e9))
                    end = perf_counter_ns()
                    backlog = len(sent) - len(observed)
                    while len(observed) < n and perf_counter_ns() - end < 5_000_000_000:
                        sleep(0.001)
                    shutdown = perf_counter_ns()
                    stop.set()
                    stats = future.result(timeout=15)
                    finish = perf_counter_ns()
        finally:
            stop.set()
    expected = {
        raw: (stream[raw], PARSERS[stream[raw]].version)
        for raw, ok in observed.items()
        if ok and stream[raw] != "malformed"
    }
    check(
        observed.keys() <= sent.keys() and committed.keys() == expected.keys(),
        "delivery reconciliation",
    )
    check(
        stats.received == len(observed)
        and stats.dropped == sum(not ok for ok in observed.values())
        and stats.accepted == len(expected)
        and stats.rejected
        == sum(ok and stream[raw] == "malformed" for raw, ok in observed.items()),
        "counter reconciliation",
    )
    lost = n - stats.received
    check(kind == "udp" or not (lost or stats.dropped), "TCP delivery incomplete")
    with closing(connect_read_only(path)) as db:
        sid, protocol, host, status, *counts = db.execute(
            "SELECT session_id,transport,listen_host,status,received,accepted,rejected,dropped FROM collector_sessions"
        ).fetchone()
        check(
            (protocol, host, status) == (kind, HOST, "stopped")
            and counts
            == [stats.received, stats.accepted, stats.rejected, stats.dropped],
            "persisted counters",
        )
        verify_rows(db, expected, peer=(kind, port, sid))
    latencies = [stamp - sent[raw] for raw, stamp in committed.items()]
    high = udp.DEFAULT_QUEUE_CAPACITY * 0.8
    tail = depths[-max(1, len(depths) // 10) :]
    saturated = bool(
        lost
        or stats.dropped
        or backlog > max(2, n // 20)
        or (tail and min(tail) >= high)
    )
    return (
        result
        | asdict(stats)
        | files(path)
        | percentiles(latencies, "delivery_")
        | dict(
            attempted=n,
            sent=len(sent),
            unobserved=lost,
            committed=len(committed),
            achieved_rate=n * 1e9 / (end - start),
            queue_peak=max(depths, default=0),
            queue_capacity=udp.DEFAULT_QUEUE_CAPACITY,
            backlog=backlog,
            receive_wait_ms=(shutdown - end) / 1e6,
            drain_ms=(finish - shutdown) / 1e6,
            saturated=int(saturated),
        )
    )


def collector(root: Path, kind: str, rate: int, seed: int, duration: int):
    def trial(warm: bool):
        with TemporaryDirectory(dir=root) as tmp:
            n = min(rate, 20) if warm else rate * duration
            return run_stream(Path(tmp) / "live.db", kind, rate, n, seed)

    return trial
