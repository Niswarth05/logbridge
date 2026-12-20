"""Common timing units, correctness gates and aggregate-only measurements."""

import math
import resource
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from statistics import median
from time import perf_counter_ns, process_time_ns


def check(ok: bool, message: str) -> None:
    if not ok:
        raise AssertionError(message)


def summary(runs: list[dict]) -> dict:
    """Reduce repeated observations while keeping each trial available for audit."""
    keys = runs[0].keys()
    check(all(r.keys() == keys for r in runs), "inconsistent trial keys")
    result = {}
    for key in keys:
        values = [r[key] for r in runs]
        result[key] = dict(min=min(values), median=median(values), max=max(values))
    return result


def percentiles(ns: list[int], prefix: str = "") -> dict:
    """Nearest rank, in milliseconds. Include the denominator for short runs."""
    ordered = sorted(ns)
    return {prefix + "observations": len(ns)} | {
        f"{prefix}p{p}_ms": ordered[math.ceil(p * len(ns) / 100) - 1] / 1e6
        for p in (50, 95, 99)
        if ordered
    }


@contextmanager
def timer(count: int) -> Iterator[dict]:
    """Time one operation stream, including Python dispatch and instrumentation."""
    out = {}
    cpu = process_time_ns()
    start = perf_counter_ns()
    yield out
    elapsed = (perf_counter_ns() - start) / 1e9
    used = (process_time_ns() - cpu) / 1e9
    out.update(
        count=count,
        seconds=elapsed,
        cpu_s=used,
        cpu_pct=100 * used / elapsed,
        per_second=count / elapsed,
        mean_us=elapsed * 1e6 / count,
        peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    )


def files(path: Path) -> dict:
    """Snapshot logical sizes, including any remaining SQLite sidecars."""
    result = {}
    for suffix in ("", "-journal", "-wal", "-shm"):
        file = path.with_name(path.name + suffix)
        result[(suffix[1:] or "database") + "_bytes"] = (
            file.stat().st_size if file.exists() else 0
        )
    return result


def integrity(db: sqlite3.Connection) -> None:
    check(
        db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "integrity check"
    )
    check(db.execute("PRAGMA foreign_key_check").fetchone() is None, "foreign keys")
