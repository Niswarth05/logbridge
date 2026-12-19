"""Offline Stage 7A.2 comparison. Emit aggregate metrics only."""

import argparse
import json
import sqlite3
import tracemalloc
from collections import Counter, defaultdict
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import perf_counter
from zipfile import ZipFile

from logbridge.fingerprint import structural_fingerprint
from logbridge.parsers import ParseError
from logbridge.parsers.registry import UnrecognizedFormat, record_parser
from logbridge.records import record_body
from logbridge.structural_groups import describe, relate
from logbridge.unknown_analysis import analyze_samples
from logbridge.unknown_storage import RetentionPolicy, UnknownStore

from .acquire import verify
from .corpus import FIREWALL, Record, digest, load, split
from .metrics import grouping, ratio
from .native import fresh_firewall


def unused(root: Path, previous: list[Record]) -> list[Record]:
    """Hold out unseen bodies, including service-port near-copy exclusions."""

    def key(raw):
        cols = raw.split(",")
        return tuple([cols[0], cols[2], *cols[4:]])

    seen = {key(r.raw) for r in previous + fresh_firewall(root, previous)}
    with ZipFile(root / "firewall.zip") as archive:
        lines = archive.read("log2.csv").decode("ascii").splitlines(keepends=True)[1:]
    return [
        Record(line, "ports", line.split(",")[1])
        for line in sorted(set(lines), key=digest)
        if key(line) not in seen
    ][:4096]


def eligible(rows):
    parse = record_parser("auto")
    for row in rows:
        try:
            parse(row.raw)
        except UnrecognizedFormat:
            yield row
        except ParseError:
            continue


def replay(rows: list[Record], policy: RetentionPolicy) -> dict:
    """Measure retention and primary analysis. Separately score the full stream."""
    start = datetime(2000, 1, 1, tzinfo=UTC)
    retained = defaultdict(list)
    with closing(sqlite3.connect(":memory:")) as db:
        tracemalloc.start()
        then = perf_counter()
        store = UnknownStore(db, policy)
        for i, row in enumerate(rows, 1):
            store.retain(
                row.raw.encode(),
                received_at=start + timedelta(seconds=i),
                source_type="file",
                line_number=i,
            )
        for gid, i in db.execute(
            "SELECT group_id,line_number FROM unknown_samples ORDER BY received_at"
        ):
            retained[gid].append(rows[i - 1])
        states = Counter(
            analyze_samples([r.raw for r in values])["status"]
            for values in retained.values()
        )
        elapsed = perf_counter() - then
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        evicted_groups = db.execute(
            "SELECT evicted_groups FROM unknown_retention"
        ).fetchone()[0]
    kept = sum(map(len, retained.values()))
    counts = Counter(
        kept=kept,
        evicted=len(rows) - kept,
        evicted_groups=evicted_groups,
        ms=round(elapsed * 1000),
        peak_bytes=peak,
        **states,
    )
    for group in retained.values():
        counts["distinct"] += len({record_body(r.raw) for r in group})
        counts["profiles"] += len({describe(r.raw) for r in group})
        counts["templates"] += len({r.label for r in group})
    # Count what an inspector could still distinguish after eviction. Different
    # policies select different records, so do not compare their pair ratios.
    kept_rows = [r for group in retained.values() for r in group]
    tracemalloc.start()
    then = perf_counter()
    if policy.strategy == "representative":
        signatures = [describe(r.raw) for r in kept_rows]
        partitions = relate(signatures).families
        visible = [partitions[s] for s in signatures]
    else:
        visible = [structural_fingerprint(r.raw) for r in kept_rows]
    counts["inspection_us"] = round((perf_counter() - then) * 1_000_000)
    counts["inspection_peak"] = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    observed = grouping(
        (gid, row.label) for gid, row in zip(visible, kept_rows, strict=True)
    )
    counts["visible_groups"] = observed["groups"]
    counts["visible_mixed"] = observed["merged"]
    # Offline scoring has access to pre-eviction shapes, unlike Studio.
    if policy.strategy == "latest":
        ids = [structural_fingerprint(r.raw) for r in rows]
    else:
        shapes = [describe(r.raw) for r in rows]
        families = relate(shapes).families
        ids = [families[s] for s in shapes]
    stats = grouping((gid, row.label) for gid, row in zip(ids, rows, strict=True))
    return {**counts, **{k: v for k, v in stats.items() if isinstance(v, int)}}


def score(counts):
    tp, pred, ref = (
        counts[k] for k in ("true_pairs", "predicted_pairs", "reference_pairs")
    )
    return dict(
        counts,
        precision=ratio(tp, pred),
        recall=ratio(tp, ref),
        f1=ratio(2 * tp, pred + ref),
    )


def compare(cohort):
    result = {}
    for strategy in ("latest", "representative"):
        policy = RetentionPolicy(strategy=strategy)
        metrics = {name: replay(rows, policy) for name, rows in cohort.items()}
        totals = Counter()
        for values in metrics.values():
            totals.update(values)
        totals["peak_bytes"] = max(m["peak_bytes"] for m in metrics.values())
        totals["inspection_peak"] = max(m["inspection_peak"] for m in metrics.values())
        result[strategy] = {
            k: score(v) for k, v in {**metrics, "overall": totals}.items()
        }
    return result


def run(root: Path) -> dict:
    verify(root)
    sources = load(root)
    development, held = {}, {}
    for name, rows in sources.items():
        training, controls, _ = split(name, rows)
        for cohort, examples in ((development, training), (held, controls)):
            if unknown := list(eligible(examples)):
                cohort[name] = unknown
    return dict(
        development=compare(development),
        held=compare(held),
        fresh=compare({FIREWALL: list(eligible(unused(root, sources[FIREWALL])))}),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(json.dumps(run(args.data), indent=2, sort_keys=True) + "\n")
