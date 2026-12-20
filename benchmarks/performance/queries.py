"""Paired direct reads and ASGI responses, excluding browser and network time."""

import json
from collections import Counter
from functools import partial
from pathlib import Path
from random import Random
from time import perf_counter_ns
from urllib.parse import urlencode

from logbridge.parsers.registry import PARSERS, record_parser
from logbridge.search import EventQuery, search_page
from logbridge.statistics import event_statistics
from logbridge.storage import (
    insert_events,
    load_event,
    open_event_database,
    verify_event,
)
from logbridge.unknown_queries import (
    DiscoveryIndex,
    retained_group,
    structure,
    suggestions,
)

from .metrics import check, percentiles, timer
from .records import sample, seed_groups
from .writes import verify_rows


def prepare(path: Path, n: int, seed: int):
    """Untimed load with production serialization and digests. No write-rate claim."""
    gid = seed_groups(path)
    parse = record_parser("auto")
    expected = {}
    counts = Counter()
    with open_event_database(path) as db, db:
        for i in range(n):
            raw, name = sample("mixed", i, seed)
            expected[raw] = (name, PARSERS[name].version)
            counts[name] += 1
            event = parse(raw)
            eid = str(event.event_id)
            insert_events(db, [(eid, json.dumps(event.to_dict()))])
    with open_event_database(path) as db:
        verify_rows(db, expected)
    return gid, eid, counts


def operations(path: Path, n: int, seed: int):
    gid, eid, counts = prepare(path, n, seed)
    index = DiscoveryIndex(path)
    groups = "/unknown/groups"
    detail = groups + "/" + gid
    event = "/events/" + eid
    yield (
        "stats",
        "/stats",
        partial(event_statistics, path),
        lambda obj: obj["total_events"] == n and obj["by_parser"] == counts,
    )
    for label, filters, role in (
        ("recent", {}, None),
        ("parser", {"parser": "ssh"}, "ssh"),
        ("source", {"source_ip": "192.0.2.10"}, "ufw"),
        ("failure", {"category": "authentication", "outcome": "failure"}, "ssh"),
        ("http", {"http_status": 403}, "nginx"),
        (
            "combined",
            {"parser": "ufw", "source_ip": "192.0.2.10", "action": "block"},
            "ufw",
        ),
        ("pagination", {"offset": n // 2}, None),
    ):
        query = EventQuery(limit=25, **filters)
        total = counts[role] if role else n
        yield (
            label,
            "/events?" + urlencode({"limit": 25, **filters}),
            partial(search_page, path, query),
            partial(page_matches, total, role),
        )
    yield (
        "inspect",
        event,
        partial(load_event, path, eid),
        lambda o: o["event_id"] == eid,
    )
    yield (
        "verify",
        event + "/verify",
        partial(verify_event, path, eid),
        lambda o: o["status"] == "verified",
    )
    yield "groups", groups, partial(index.groups, 10, 0, ""), lambda o: o["total"] == 4
    yield (
        "analysis",
        detail + "/analysis",
        lambda: structure(retained_group(path, gid)),
        lambda o: o["distinct_samples"] == 2,
    )
    yield (
        "suggestions",
        detail + "/suggestions",
        lambda: suggestions(retained_group(path, gid)),
        lambda o: len(o["suggested"]) == 6,
    )


def page_matches(total: int, role: str | None, obj: dict) -> bool:
    events = obj["events"]
    return (
        obj["total"] == total
        and len(events) == 25
        and all(not role or e["parser_id"] == role for e in events)
    )


def normalize_direct(name: str, result):
    if isinstance(result, tuple):
        rows, total = result
        return {"events": [json.loads(row) for row in rows], "total": total}
    if name == "verify":
        return {"status": result}
    if name == "inspect":
        return json.loads(result)
    return result


def queries(root: Path, n: int, seed: int, observations: int):
    from fastapi.testclient import TestClient

    from logbridge.api import create_app

    path = root / "queries.db"
    probes = list(operations(path, n, seed))
    app = create_app(path)
    rng = Random(seed)

    def trial(warm: bool):
        repeats = 2 if warm else observations
        rng.shuffle(probes)
        with (
            TestClient(app, base_url="http://127.0.0.1") as client,
            timer(2 * len(probes) * repeats) as result,
        ):
            for label, route, read, valid in probes:
                direct = []
                api = []
                for _ in range(repeats):
                    start = perf_counter_ns()
                    rows = read()
                    direct.append(perf_counter_ns() - start)
                    start = perf_counter_ns()
                    response = client.get("/api/v1" + route)
                    api.append(perf_counter_ns() - start)
                    check(response.status_code == 200, label + " HTTP failure")
                    left = normalize_direct(label, rows)
                    right = response.json()
                    check(valid(left) and valid(right), label + " query mismatch")
                    if "events" in left:
                        check(left["events"] == right["events"], "event ordering")
                result.update(percentiles(direct, label + "_direct_"))
                result.update(percentiles(api, label + "_api_"))
        return result

    return trial
