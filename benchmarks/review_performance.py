"""One local comparison trial. Run this same file against each source tree."""

import inspect
import json
import tracemalloc
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from benchmarks.performance.records import sample, seed_groups
from logbridge.expectations import parse_expectations
from logbridge.mapping_validation import Assignment
from logbridge.parser_generation import ParserSettings, generate_parser
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.registry import record_parser
from logbridge.registration import RegistrationService, Review
from logbridge.search import EventQuery, search_page
from logbridge.semantic_validation import validate_samples
from logbridge.storage import insert_events, open_event_database
from logbridge.unknown_queries import retained_group, suggestions


def labels() -> bytes:
    """Synthetic, independently labeled firewall probes, prepared before review."""
    samples = []
    for i in range(41, 73):
        samples.append(
            dict(
                id=f"r{i}",
                record=f"SRC=192.0.2.{i} DST=198.51.100.8 SPT=50501 DPT=443 PROTO=TCP ACTION=DENY",
                expected=dict(
                    source_ip=f"192.0.2.{i}",
                    destination_ip="198.51.100.8",
                    action="block",
                ),
            )
        )
    return json.dumps(
        dict(
            schema_version=1,
            fields=["source_ip", "destination_ip", "action"],
            samples=samples,
        )
    ).encode()


def measure(function, trace: bool):
    if trace:
        tracemalloc.start()
    start = perf_counter_ns()
    value = function()
    elapsed = (perf_counter_ns() - start) / 1000
    if trace:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return value, peak
    return value, elapsed


def review_trial(db: Path, payload: bytes | None, trace: bool) -> dict:
    gid = seed_groups(db)
    page = retained_group(db, gid)
    report = suggestions(page)
    assignments = tuple(
        Assignment(f["position"], f["key"], f["target"]) for f in report["suggested"]
    )
    rule = report["detection"]
    settings = ParserSettings(
        "bench-active",
        "Synthetic",
        "1.0.0",
        "network",
        "firewall",
        "lab",
        rule["prefix"],
        tuple(rule["contains"]),
        True,
        True,
    )
    args = (gid, page["revision"], assignments, settings)
    draft = generate_parser(page, *args)
    review = Review(*args, draft.digest)
    service = RegistrationService(db)
    options = {}
    approval = {}
    if "expectations" in inspect.signature(service.test).parameters:
        options["expectations"] = payload
        approval["acknowledge_semantic_risk"] = payload is None
    times = {}
    if payload:
        parse = DeclarativeParser(draft.definition).parse
        result, times["validate"] = measure(
            lambda: validate_samples(parse, parse_expectations(payload)), trace
        )
        assert result["status"] == "passed" and result["compared"] == 96
        if not options:
            return times
    prefix = "labeled" if payload else "plain"
    result, times[prefix + "_test"] = measure(
        lambda: service.test(review, **options), trace
    )
    assert result["passed"]
    if payload:
        assert result["semantic"]["status"] == "passed"
    saved, times[prefix + "_approve"] = measure(
        lambda: service.register(
            review,
            review_token=result["review_token"],
            approved=True,
            acknowledge_warnings=True,
            **options,
            **approval,
        ),
        trace,
    )
    assert not saved["replayed"]
    return times


def ingestion_trial(db: Path) -> dict:
    rows = [sample("mixed", i, 73)[0] for i in range(1500)]
    parse = record_parser("auto")
    with open_event_database(db) as conn:
        start = perf_counter_ns()
        for offset in range(0, len(rows), 25):
            events = [parse(raw) for raw in rows[offset : offset + 25]]
            with conn:
                insert_events(
                    conn, ((str(e.event_id), json.dumps(e.to_dict())) for e in events)
                )
        rate = len(rows) * 1e9 / (perf_counter_ns() - start)
    query = EventQuery(parser="nginx", limit=50)
    timings = []
    for _ in range(51):
        (page, total), elapsed = measure(lambda: search_page(db, query), False)
        assert len(page) == 50 and total == 500
        timings.append(elapsed)
    return dict(events_per_second=rate, search_us=median(timings[1:]))


def trial() -> dict:
    """Return median microseconds and separate Python allocation peaks in bytes."""
    payload = labels()
    with TemporaryDirectory() as root:
        path = Path(root)
        result = {}
        for trace, count, key in [(False, 12, "us"), (True, 3, "peak_bytes")]:
            runs = []
            for n in range(count):
                run = {}
                for i, data in enumerate([None, payload]):
                    run.update(review_trial(path / f"{key}-{n}-{i}.db", data, trace))
                runs.append(run)
            result[key] = {name: median(r[name] for r in runs[1:]) for name in runs[0]}
        return {**result, **ingestion_trial(path / "mixed.db")}


if __name__ == "__main__":
    print(json.dumps(trial(), sort_keys=True))
