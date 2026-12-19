"""Analyze all discovery fingerprints, then replay with default SQLite retention."""

import sqlite3
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from logbridge.fingerprint import structural_fingerprint
from logbridge.parsers import ParseError
from logbridge.parsers.registry import UnrecognizedFormat, record_parser
from logbridge.unknown_analysis import analyze_samples
from logbridge.unknown_storage import (
    MAX_SAMPLES_PER_GROUP,
    RetentionPolicy,
    UnknownStore,
)

from .corpus import Record
from .metrics import grouping


def retain(db: sqlite3.Connection, name: str, rows: list[Record]) -> dict:
    """Use deterministic ingestion order, independent of the source clock."""
    policy = RetentionPolicy()
    store = UnknownStore(db, policy)
    parse = record_parser("auto")
    groups = defaultdict(list)
    for index, row in enumerate(rows, 1):
        try:
            parse(row.raw)
        except UnrecognizedFormat:
            fingerprint = structural_fingerprint(row.raw)
            groups[fingerprint].append(row)
            store.retain(
                row.raw.encode(),
                received_at=datetime(2000, 1, 1, tzinfo=UTC) + timedelta(seconds=index),
                source_type="file",
                filename=name,
                line_number=index,
            )
        except ParseError:
            continue
    pairs = [(fp, r.label) for fp, items in groups.items() for r in items]
    by_status = Counter()
    maximum_window = Counter()
    problems = Counter()
    for items in groups.values():
        report = analyze_samples([r.raw for r in items[-policy.samples_per_group :]])
        larger = analyze_samples([r.raw for r in items[-MAX_SAMPLES_PER_GROUP:]])
        maximum_window[larger["status"]] += 1
        by_status[report["status"]] += 1
        problems.update(report.get("warnings", [])[1:])
    kept = defaultdict(list)
    for group, raw in db.execute(
        "SELECT group_id,raw_record FROM unknown_samples ORDER BY received_at"
    ):
        kept[group].append(raw.decode())
    n = sum(map(len, kept.values()))
    return dict(
        discovery=len(rows),
        **grouping(pairs),
        inference=dict(by_status),
        last_16_inference=dict(maximum_window),
        issues=dict(problems),
        retained=n,
        evicted=len(pairs) - n,
        retained_groups=len(kept),
        group_evictions=db.execute(
            "SELECT evicted_groups FROM unknown_retention"
        ).fetchone()[0],
        after_retention=dict(
            Counter(analyze_samples(items)["status"] for items in kept.values())
        ),
    )
