"""Compare the original traced 7A.2 timer to an independent writer profile."""

import cProfile
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from pstats import Stats

from benchmarks.real.acquire import verify
from benchmarks.real.corpus import load, split
from benchmarks.real.structural import eligible, replay
from logbridge.unknown_storage import RetentionPolicy, UnknownStore

from .metrics import check, integrity, timer
from .records import EPOCH


def real_replay(root: Path, kind: str):
    """Replay only verified development zero matches in original dataset order."""
    verify(root)
    cohorts = [
        list(eligible(split(name, rows)[0])) for name, rows in load(root).items()
    ]
    cohorts = [rows for rows in cohorts if rows]
    n = sum(map(len, cohorts))
    check(n == 5612, "unexpected Stage 7A.2 development cohort")
    policy = RetentionPolicy(strategy=kind)

    def trial(warm: bool):
        totals = Counter()
        for rows in cohorts:
            totals.update(replay(rows, policy))
        check(totals["kept"] + totals["evicted"] == n, "real retention counts")

        def write():
            for rows in cohorts:
                with closing(sqlite3.connect(":memory:")) as db:
                    store = UnknownStore(db, policy)
                    for i, row in enumerate(rows, 1):
                        store.retain(
                            row.raw.encode(),
                            received_at=EPOCH + timedelta(seconds=i),
                            source_type="file",
                            line_number=i,
                        )
                    integrity(db)
                    check(
                        db.execute(
                            "SELECT observations FROM unknown_retention"
                        ).fetchone()[0]
                        == len(rows),
                        "incomplete replay",
                    )

        with timer(n) as result:
            write()
        profiler = cProfile.Profile()
        profiler.runcall(write)
        stats = Stats(profiler)
        result["profile_s"] = stats.total_tt
        for (_, _, name), (
            _primitive,
            calls,
            self_time,
            cumulative,
            _,
        ) in stats.stats.items():
            if name in (
                "_trim_representatives",
                "representatives",
                "describe",
                "_apply_limits",
                "structural_fingerprint",
                "record_body",
                "_row",
                "columns",
                "iter_tokens",
            ):
                result[name + "_calls"] = calls
                result[name + "_cumulative_s"] = cumulative
                result[name + "_self_s"] = self_time
        return result | {
            k: totals[k]
            for k in ("ms", "kept", "evicted", "distinct", "profiles", "evicted_groups")
        }

    return trial
