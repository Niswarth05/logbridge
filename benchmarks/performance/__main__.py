"""Run isolated serial benchmarks. The output directory must be new."""

import argparse
import json
import os
import platform
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import UTC, datetime
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory

from logbridge.parsers.registry import MAX_CUSTOM_PARSERS

from .parsing import KINDS

SECTIONS = ("parse", "registry", "storage", "retention", "real", "queries", "live")
MIB = 1024**2


def available_mib() -> int:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) // 1024
    raise RuntimeError("MemAvailable unavailable")


def probe(*args: str) -> str:
    try:
        return subprocess.check_output(
            args, stderr=subprocess.DEVNULL, text=True, timeout=5
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def environment(root: Path) -> dict:
    with (
        TemporaryDirectory(dir=root) as tmp,
        closing(sqlite3.connect(Path(tmp) / "probe.db")) as db,
    ):
        settings = {
            key: db.execute("PRAGMA " + key).fetchone()[0]
            for key in (
                "journal_mode",
                "synchronous",
                "page_size",
                "cache_size",
                "temp_store",
                "busy_timeout",
                "foreign_keys",
            )
        }
    cpu = next(
        (
            line.split(":", 1)[1].strip()
            for line in Path("/proc/cpuinfo").read_text().splitlines()
            if line.startswith("model name")
        ),
        "unknown",
    )
    git = (
        ["git", "--git-dir=.git-local", "--work-tree=."]
        if Path(".git-local").is_dir()
        else ["git"]
    )
    return dict(
        started=datetime.now(UTC).isoformat(),
        os=platform.platform(),
        cpu=cpu,
        cores=len(os.sched_getaffinity(0)),
        available_mib=available_mib(),
        disk_free_mib=shutil.disk_usage(root).free // MIB,
        storage=probe("findmnt", "-no", "SOURCE,FSTYPE", "-T", str(root)),
        python=platform.python_version(),
        sqlite=sqlite3.sqlite_version,
        pragmas=settings,
        commit=probe(*git, "rev-parse", "HEAD"),
        production_diff=probe(*git, "diff", "--stat", "HEAD", "--", "src"),
    )


def arguments(argv=None) -> dict:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--quick", action="store_true")
    p.add_argument(
        "--output",
        default="dist/performance-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f"),
    )
    p.add_argument("--data", default="dist/real-data")
    p.add_argument("--sections", nargs="+", choices=SECTIONS)
    p.add_argument("--seed", type=int, default=73)
    p.add_argument("--repetitions", type=int, default=3)
    p.add_argument("--observations", type=int, default=100)
    p.add_argument("--counts", nargs="+", type=int)
    p.add_argument("--db-counts", nargs="+", type=int)
    p.add_argument("--rates", nargs="+", type=int)
    p.add_argument("--duration", type=int, default=2)
    p.add_argument("--memory-mib", type=int, default=1024)
    p.add_argument("--file-mib", type=int, default=256)
    p.add_argument("--reserve-mib", type=int, default=1024)
    p.add_argument("--timeout", type=int, default=300)
    c = vars(p.parse_args(argv))
    if c["sections"] is None:
        c["sections"] = [s for s in SECTIONS if s != "real" or not c["quick"]]
    if len(c["sections"]) != len(set(c["sections"])):
        p.error("choose each section once")
    for key, quick, full, low, high in [
        ("counts", [1000], [1000, 10000, 100000, 1000000], 1, 1000000),
        ("db_counts", [100], [1000, 3000], 100, 100000),
        ("rates", [10], [10, 100, 500, 1000], 1, 1000),
    ]:
        values = c[key] or (quick if c["quick"] else full)
        if (
            sorted(set(values)) != values
            or len(values) > 10
            or not low <= values[0] <= values[-1] <= high
        ):
            p.error(f"{key} requires 1–10 increasing values within {low}..{high}")
        c[key] = values
    for key, low, high in [
        ("repetitions", 3, 20),
        ("observations", 100, 1000),
        ("duration", 1, 30),
        ("memory_mib", 128, 4096),
        ("file_mib", 8, 1024),
        ("reserve_mib", 128, 65536),
        ("timeout", 1, 3600),
        ("seed", 0, 2**32 - 1),
    ]:
        if not low <= c[key] <= high:
            p.error(f"{key} must be within {low}..{high}")
    return c


def cases(c: dict):
    for section in c["sections"]:
        if section == "parse":
            for n in c["counts"]:
                for kind in KINDS if n <= 100000 else ["mixed"]:
                    yield section, kind, n
        elif section == "registry":
            for size in (0, 5, 10, 25, 50):
                if size <= MAX_CUSTOM_PARSERS:
                    for mode in ("hit", "miss", "custom") if size else ("hit", "miss"):
                        yield section, f"{mode}-{size}", min(max(c["counts"]), 10000)
        elif section == "live":
            for kind in ("udp", "tcp"):
                for rate in c["rates"]:
                    yield section, kind, rate
        elif section == "real":
            for kind in ("latest", "representative"):
                yield section, kind, 0
        else:
            for n in c["db_counts"]:
                for kind in {
                    "storage": ["file", "active", "transport"],
                    "retention": ["disabled", "latest", "representative"],
                    "queries": ["read"],
                }[section]:
                    yield section, kind, n


def guard(root: Path, c: dict, case: dict) -> str | None:
    if available_mib() < c["memory_mib"] + 256:
        return "insufficient available memory"
    if shutil.disk_usage(root).free < (c["reserve_mib"] + 3 * c["file_mib"]) * MIB:
        return "disk reserve"
    section, n = case["section"], case["n"]
    if section == "queries" and any(
        find_spec(package) is None for package in ("fastapi", "httpx")
    ):
        return "requires optional api and api-test extras"
    if section == "real" and not Path(c["data"]).is_dir():
        return "local Stage 7A data unavailable"
    if section == "live":
        n *= c["duration"]
    if (
        section in ("storage", "queries", "live")
        and n * 4096 + MIB > c["file_mib"] * MIB
    ):
        return "conservative database size limit"
    if section == "parse" and n * 512 + 96 * MIB > c["memory_mib"] * MIB:
        return "conservative input memory limit"
    return None


def run(config: dict) -> int:
    root = Path(config["output"])
    root.mkdir(parents=True, exist_ok=False)
    report = dict(config=config, environment=environment(root), cases=[])
    stop = {}
    failed = False
    for section, kind, n in cases(config):
        entry = dict(section=section, kind=kind, n=n)
        report["cases"].append(entry)
        print(section, kind, n, flush=True)
        reason = stop.get(kind) or guard(root, config, entry)
        if not reason:
            with TemporaryDirectory(dir=root) as temp:
                try:
                    proc = subprocess.run(
                        [sys.executable, "-m", "benchmarks.performance.worker"],
                        input=json.dumps([temp, entry, config]),
                        text=True,
                        stdout=subprocess.PIPE,
                        timeout=config["timeout"],
                    )
                except subprocess.TimeoutExpired:
                    reason = "case time limit"
                else:
                    if proc.returncode:
                        entry["failed"] = proc.returncode
                        failed = True
                    else:
                        entry.update(json.loads(proc.stdout))
        if reason:
            entry["skipped"] = reason
            print("Skipped", reason, flush=True)
        if section == "live" and (
            reason or "failed" in entry or entry["summary"]["saturated"]["median"]
        ):
            stop[kind] = "previous rate saturated or incomplete"
        tmp = root / "partial.json"
        tmp.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
        tmp.replace(root / "results.json")
    print(root / "results.json")
    return int(failed)


if __name__ == "__main__":
    sys.exit(run(arguments()))
