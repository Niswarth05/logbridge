"""Production per-record commits on disk. Verification is outside timed intervals."""

import json
import sqlite3
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from logbridge.collection_monitor import CollectionSession, CollectorStats
from logbridge.collector_storage import open_udp_database, save_udp_event
from logbridge.parsers.registry import PARSERS, UnrecognizedFormat, record_parser
from logbridge.storage import insert_event, open_event_database
from logbridge.structural_groups import describe
from logbridge.unknown_storage import RetentionPolicy, UnknownStore

from .metrics import check, files, integrity, percentiles, timer
from .records import EPOCH, active, sample


def verify_rows(
    db: sqlite3.Connection, expected: dict, *, registration=None, peer=None
) -> None:
    """Reconcile all rows by unique body, independent of delivery order."""
    integrity(db)
    remaining = expected.copy()
    for eid, payload, digest in db.execute("SELECT * FROM events"):
        check(sha256(payload.encode()).hexdigest() == digest, "event digest")
        event = json.loads(payload)
        raw = event["raw_log"]
        check(
            event["event_id"] == eid and raw in remaining,
            "duplicate or unexpected sequence",
        )
        check(
            (event["parser_id"], event["parser_version"]) == remaining.pop(raw),
            "parser identity",
        )
        if registration:
            check(
                (event["registry_revision"], event["definition_sha256"])
                == registration,
                "parser provenance",
            )
    check(not remaining, "missing sequences")
    if peer:
        transport, _, _ = peer
        check(transport in ("udp", "tcp"), "bad transport")
        rows = db.execute(f"""SELECT payload,sender_ip,sender_port,received_at,transport,session_id,
                     json_extract(event_json,'$.raw_log')
                     FROM {transport}_event_provenance JOIN events USING(event_id)
                     JOIN collection_event_sessions USING(event_id)""")
        seen = 0
        for body, ip, observed, stamp, protocol, session, raw in rows:
            check(
                body == raw.encode()
                and stamp.endswith("+00:00")
                and ip == "127.0.0.1"
                and (protocol, observed, session) == peer,
                "transport provenance",
            )
            seen += 1
        check(seen == len(expected), "transport links")


def ingest(path: Path, kind: str, n: int, seed: int) -> dict:
    """Include automatic parsing, JSON, hashing and the real synchronous store."""
    registration = None
    peer = None
    if kind == "active":
        snap, digest = active(path)
        registration = (snap.revision, digest)
        parse = record_parser("auto", snap.parsers)
    else:
        parse = record_parser("auto")
    stream = [sample("active" if registration else "mixed", i, seed) for i in range(n)]
    expected = {
        raw: (name, "1.0.0" if registration else PARSERS[name].version)
        for raw, name in stream
    }
    check(len(expected) == n, "duplicate input")
    latencies = []
    opener = open_udp_database if kind == "transport" else open_event_database
    with opener(path) as db:
        if kind == "transport":
            session = CollectionSession(db, "udp", "127.0.0.1", 1514)
            peer = ("udp", 1515, session.session_id)
        before = files(path)["database_bytes"]
        with timer(n) as metrics:
            for raw, _ in stream:
                event = parse(raw)
                if peer:
                    start = perf_counter_ns()
                    save_udp_event(
                        db,
                        event,
                        payload=raw.encode(),
                        sender_ip="127.0.0.1",
                        sender_port=1515,
                        received_at=EPOCH,
                        session_id=session.session_id,
                    )
                else:
                    payload = json.dumps(event.to_dict())
                    start = perf_counter_ns()
                    insert_event(db, str(event.event_id), payload)
                latencies.append(perf_counter_ns() - start)
        if peer:
            session.record(CollectorStats(n, n), 0, {}, status="stopped")
        verify_rows(db, expected, registration=registration, peer=peer)
    sizes = files(path)
    growth = sizes["database_bytes"] - before
    return (
        metrics
        | sizes
        | percentiles(latencies, "commit_")
        | dict(committed=n, growth_bytes=growth, bytes_per_event=growth / n)
    )


def retention(path: Path, kind: str, n: int, seed: int) -> dict:
    """Use one unknown stream with occasional repeated bodies and emitter variants."""
    rows = [
        f"Jan  1 10:00:00 lab {('mail', 'cron', 'ssh')[i % 3 if i % 11 == 0 else 0]}[5]: Ready {seed + i // 3}"
        for i in range(n)
    ]
    parse = record_parser("auto")
    with open_event_database(path) as db:
        before = files(path)["database_bytes"]
        store = (
            None
            if kind == "disabled"
            else UnknownStore(db, RetentionPolicy(strategy=kind))
        )
        with timer(n) as metrics:
            for i, raw in enumerate(rows, 1):
                try:
                    parse(raw)
                except UnrecognizedFormat:
                    if store:
                        store.retain(
                            raw.encode(),
                            received_at=EPOCH + timedelta(seconds=i),
                            source_type="file",
                            line_number=i,
                        )
                else:
                    raise AssertionError("unexpected detection")
        integrity(db)
        profiles = set()
        distinct = set()
        kept = evicted = groups = 0
        if store:
            total, groups = db.execute(
                "SELECT observations,evicted_groups FROM unknown_retention"
            ).fetchone()
            check(total == n, "unknown observations")
            for raw, digest, line in db.execute(
                "SELECT raw_record,sha256,line_number FROM unknown_samples"
            ):
                check(
                    rows[line - 1].encode() == raw
                    and sha256(raw).hexdigest() == digest,
                    "sample evidence",
                )
                kept += 1
                profiles.add(describe(raw.decode()))
                distinct.add(raw)
            evicted = total - kept
            check(kept == min(n, 5) and groups == 0, "retention capacity")
        else:
            check(
                not db.execute(
                    "SELECT 1 FROM sqlite_schema WHERE name='unknown_samples'"
                ).fetchone(),
                "disabled retention",
            )
    sizes = files(path)
    return (
        metrics
        | sizes
        | dict(
            growth_bytes=sizes["database_bytes"] - before,
            profiles=len(profiles),
            distinct=len(distinct),
            kept=kept,
            evicted=evicted,
            evicted_groups=groups,
        )
    )


def writer(root: Path, section: str, kind: str, n: int, seed: int, config: dict):
    if section == "real":
        from .profile import real_replay

        return real_replay(Path(config["data"]), kind)
    operation = ingest if section == "storage" else retention

    def trial(warm: bool):
        with TemporaryDirectory(dir=root) as tmp:
            return operation(
                Path(tmp) / "events.db", kind, min(n, 100) if warm else n, seed
            )

    return trial
