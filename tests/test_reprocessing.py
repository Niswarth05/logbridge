"""Historical processing of synthetic observations through the real approval workflow."""

import io
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime
from hashlib import sha256

import pytest

from logbridge.activation import transition
from logbridge.cli import main
from logbridge.registry_state import RegistryError
from logbridge.reprocessing import ReprocessingService
from logbridge.reprocessing_storage import batch_detail, list_batches, provenance
from logbridge.storage import load_event, verify_event
from logbridge.unknown_storage import RetentionPolicy, UnknownStore
from test_activation import LINE, V2, _change
from test_registration import draft, register, snapshot
from test_registration import studio as studio

BASE = "/api/v1/reprocessing"


@pytest.fixture
def active(studio):
    client, db = studio
    result = register(client)
    assert result.status_code == 200, result.text
    group = client.get("/api/v1/registry/demo/1.0.0").json()["group_id"]
    transition(db, _change(db))
    return client, db, group


def preview(client, group, **extra):
    response = client.post(
        BASE + "/preview", json={"group_id": group, "parser_id": "demo", **extra}
    )
    assert response.status_code == 200, response.text
    assert "no-store" in response.headers["Cache-Control"]
    assert "192.0.2." not in response.text
    return response.json()


def confirm(client, report, **extra):
    return client.post(
        BASE + "/" + report["batch_id"] + "/confirm", json={"confirmed": True, **extra}
    )


def add(db, line=LINE, **policy):
    with closing(sqlite3.connect(db)) as con:
        UnknownStore(con, RetentionPolicy(**policy)).retain(
            line,
            received_at=datetime.now(UTC),
            source_type="collector",
            transport="udp",
            sender_ip="127.0.0.1",
            sender_port=5000,
            session_id="original",
        )


def execute(db, sql):
    with closing(sqlite3.connect(db)) as con, con:
        con.execute(sql)


def test_review_commit_history_and_version_chain(active):
    client, db, group = active
    original = snapshot(db)
    before = db.read_bytes()
    assert client.get(BASE).json()["total"] == 0
    assert client.get("/api/v1/events?reprocessing_batch=missing").json()["total"] == 0
    first = preview(client, group)
    assert first["successful"] == first["attempted"] == 3
    path = BASE + "/" + first["batch_id"]
    expected = {}
    for item in first["samples"]:
        event = client.post(
            path + "/inspect", json={"sample_id": item["sample_id"]}
        ).json()
        assert event["event_id"] == item["event_id"]
        expected[item["event_id"]] = event
    assert len(expected) == 3 and len({e["raw_log"] for e in expected.values()}) == 2
    assert confirm(client, first, confirmed=False).status_code == 422
    assert before == db.read_bytes()
    result = confirm(client, first)
    assert result.status_code == 200, result.text
    assert result.json()["samples"] == first["samples"]
    assert not result.json()["replayed"] and confirm(client, first).json()["replayed"]
    assert client.get("/api/v1/stats").json()["by_parser"] == {"nginx": 4, "demo": 3}
    assert client.get(path).json()["successful"] == 3
    assert client.get(BASE + "?group_id=" + group).json()["total"] == 1
    page = client.get("/api/v1/events?reprocessing_batch=" + first["batch_id"]).json()
    assert page["total"] == 3
    assert {e["event_id"]: e for e in page["events"]} == expected
    for eid, event in expected.items():
        assert verify_event(db, eid) == "verified"
        assert json.loads(load_event(db, eid)) == event
        source = client.get("/api/v1/events/" + eid).json()["reprocessing_provenance"]
        assert source["group_id"] == group and source["batch_id"] == first["batch_id"]
        assert (
            source["definition_sha256"]
            == event["definition_sha256"]
            == first["definition_sha256"]
        )
        assert source["registry_revision"] == event["registry_revision"] == 1
        assert (
            source["original_sha256"] == sha256(event["raw_log"].encode()).hexdigest()
        )
        assert source["received_at"] < source["reprocessed_at"]
        assert source["filename"] == "advanced-discovery.txt" and source[
            "line_number"
        ] in (1, 2, 3)
    duplicate = preview(client, group)
    assert duplicate["skipped"] == 3 and duplicate["successful"] == 0
    assert confirm(client, duplicate).status_code == 410
    prior = snapshot(db)
    assert register(client, V2, event_type="updated").status_code == 200
    transition(db, _change(db, version=V2))
    second = preview(client, group)
    assert second["repeat_count"] == 3 and confirm(client, second).status_code == 422
    assert snapshot(db) == prior
    assert confirm(client, second, allow_repeat=True).status_code == 200
    counts = client.get("/api/v1/stats").json()
    assert counts["by_parser"] == {"nginx": 4, "demo": 6}
    assert counts["by_event_type"]["updated"] == 3
    assert (
        list_batches(db, limit=1, offset=1)["batches"][0]["batch_id"]
        == first["batch_id"]
    )
    assert {s["previous_event_id"] for s in second["samples"]} == set(expected)
    for row in second["samples"]:
        assert (
            provenance(db, row["event_id"])["previous_event_id"]
            == row["previous_event_id"]
        )
        assert verify_event(db, row["event_id"]) == "verified"
    current = snapshot(db)
    assert current[0][: len(prior[0])] == prior[0]
    assert prior[0][: len(original[0])] == original[0]
    assert current[1:] == original[1:]


def test_mixed_eviction_and_detection(active):
    client, db, group = active
    other = next(
        g["group_id"]
        for g in client.get("/api/v1/unknown/groups").json()["groups"]
        if "HTTP_STATUS" in g["key_preview"]
    )
    assert preview(client, other)["detection_misses"] == 3
    add(db, LINE.replace(b"51234", b"99999"))
    add(db)
    report = preview(client, group)
    assert report["parse_failures"] == 1 and report["successful"] == 4, report
    before = snapshot(db)
    assert confirm(client, report).status_code == 200
    assert snapshot(db)[1:] == before[1:]
    eid = report["samples"][0]["event_id"]
    original = provenance(db, eid)
    assert original["transport"] == "udp" and original["sender_port"] == 5000
    assert original["sender_ip"] == "127.0.0.1" and original["session_id"] == "original"
    add(db, samples_per_group=1)
    new = preview(client, group)
    assert new["unavailable"] == 5 and new["retained"] == 1
    add(db, b"OTHER=abc", max_groups=1)
    assert confirm(client, new).status_code == 409
    assert provenance(db, eid) == original and verify_event(db, eid) == "verified"
    assert batch_detail(db, report["batch_id"])["failed"] == 1


def test_concurrent_confirmations_and_restart(active):
    _, db, group = active
    service = ReprocessingService(db)
    first, second = [service.preview(group, "demo") for _ in range(2)]
    restarted = ReprocessingService(db)
    with pytest.raises(RegistryError, match="expired"):
        restarted.confirm(first["batch_id"], confirmed=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(
            pool.map(
                lambda _: service.confirm(first["batch_id"], confirmed=True), range(4)
            )
        )
    assert sum(r["replayed"] for r in results) == 3
    assert restarted.confirm(first["batch_id"], confirmed=True)["replayed"]
    with pytest.raises(RegistryError, match="changed"):
        service.confirm(second["batch_id"], confirmed=True)
    assert list_batches(db)["total"] == 1
    add(db)
    mixed = service.preview(group, "demo")
    assert mixed["skipped"] == 3 and mixed["successful"] == 1
    assert service.confirm(mixed["batch_id"], confirmed=True)["successful"] == 1


def test_rollback_and_retry(active):
    client, db, group = active
    report = preview(client, group)
    execute(
        db,
        """CREATE TRIGGER block_batch BEFORE INSERT ON events WHEN (SELECT COUNT(*) FROM events)>4
            BEGIN SELECT RAISE(ABORT,'sensitive'); END""",
    )
    old = snapshot(db)
    result = confirm(client, report)
    assert result.status_code == 503 and "sensitive" not in result.text
    assert snapshot(db) == old and list_batches(db)["total"] == 0
    execute(db, "DROP TRIGGER block_batch")
    assert confirm(client, report).json()["successful"] == 3


@pytest.mark.parametrize(
    "change",
    ["deactivate", "switch", "definition", "tamper", "metadata", "evict", "revision"],
)
def test_recheck_under_write_lock(active, change):
    client, db, group = active
    if change == "switch":
        assert register(client, V2, event_type="new").status_code == 200
    report = preview(client, group)
    if change == "switch":
        transition(db, _change(db, version=V2))
    elif change == "deactivate":
        transition(db, _change(db, "deactivate"))
    elif change == "definition":
        execute(db, "UPDATE registered_parsers SET definition=x'00'")
    elif change == "tamper":
        execute(db, "UPDATE unknown_samples SET raw_record=x'41'")
    elif change == "metadata":
        execute(db, "UPDATE unknown_samples SET line_number=15")
    elif change == "revision":
        transition(db, _change(db, "deactivate"))
        transition(db, _change(db))
    else:
        add(db, samples_per_group=1)
    before = snapshot(db)
    result = confirm(client, report)
    assert result.status_code == 409, result.text
    assert snapshot(db) == before and not list_batches(db)["total"]


def test_protection_limits_and_expiry(active):
    client, db, group = active
    data = {"group_id": group, "parser_id": "demo"}
    path = BASE + "/preview"
    for header, status in [
        ({"Origin": "http://elsewhere"}, 403),
        ({"X-LogBridge-CSRF": "bad"}, 403),
        ({"Host": "example.org"}, 400),
    ]:
        assert client.post(path, json=data, headers=header).status_code == status
    assert client.post(path, json={**data, "extra": "x" * 5000}).status_code == 413
    for fields, status in [
        ({"events": []}, 422),
        ({"sample_ids": []}, 422),
        ({"sample_ids": ["wrong"]}, 422),
        ({"sample_ids": ["a"] * 17}, 422),
        ({"parser_id": "ufw"}, 409),
        ({"sample_revision": "outdated"}, 409),
        ({"parser_version": "wrong"}, 409),
        ({"registry_revision": 0}, 409),
    ]:
        assert client.post(path, json={**data, **fields}).status_code == status
    assert client.get(BASE + "/missing").status_code == 404
    assert client.get(BASE + "?limit=51").status_code == 422
    report = preview(client, group)
    assert confirm(client, report, confirmed=1).status_code == 422
    assert confirm(client, report, event_id="fake").status_code == 422
    service = ReprocessingService(db, ttl_seconds=0)
    expired = service.preview(group, "demo")
    with pytest.raises(RegistryError, match="expired"):
        service.confirm(expired["batch_id"], confirmed=True)
    assert not list_batches(db)["total"]


def test_cli_selection_and_cancel(active, capsys, monkeypatch):
    _, db, group = active
    opts = [group, "--parser", "demo", "--db", str(db)]
    assert main(["reprocess", "preview", *opts]) == 0
    first = json.loads(capsys.readouterr().out)
    sid = first["samples"][0]["sample_id"]
    opts += ["--sample-id", sid, "--show-events"]
    monkeypatch.setattr("sys.stdin", io.StringIO("no\nyes\n"))
    assert main(["reprocess", "confirm", *opts]) == 1
    assert list_batches(db)["total"] == 0
    assert main(["reprocess", "confirm", *opts]) == 0
    output = capsys.readouterr()
    saved = json.loads(output.out)
    assert saved["successful"] == 1 and "raw_log" in output.err
    batch = saved["batch_id"]
    args = ["--db", str(db)]
    assert main(["search", "--reprocessing-batch", batch, *args]) == 0
    assert (
        json.loads(capsys.readouterr().out)["event_id"]
        == saved["samples"][0]["event_id"]
    )
    assert main(["reprocess", "history", *args]) == 0
    assert json.loads(capsys.readouterr().out)["total"] == 1
    assert main(["reprocess", "show", batch, *args]) == 0
    assert json.loads(capsys.readouterr().out)["samples"] == saved["samples"]


def test_warning_counts_and_no_invented_time(studio):
    client, db = studio
    path, data, _ = draft(client, key="AUTH_RESULT")
    approved = client.post(path, json={**data, "acknowledge_warnings": True})
    assert approved.status_code == 200
    transition(db, _change(db))
    group = client.get("/api/v1/registry/demo/1.0.0").json()["group_id"]
    report = preview(client, group)
    assert report["warnings"] == 1 and report["successful"] == 3
    warning = next(row for row in report["samples"] if row["warnings"])
    assert confirm(client, report).json()["warnings"] == 1
    event = json.loads(load_event(db, warning["event_id"]))
    assert (
        event["normalized_timestamp"] is None and len(event["validation_warnings"]) == 1
    )


def test_collector_priority_preserved_and_cache_bound(active):
    client, db, group = active
    raw = b"<13>" + LINE
    add(db, raw)
    with closing(sqlite3.connect(db)) as con:
        sid, group = con.execute(
            "SELECT sample_id,group_id FROM unknown_samples WHERE raw_record=?", (raw,)
        ).fetchone()
    service = ReprocessingService(db)
    previews = [service.preview(group, "demo", sample_ids=[sid]) for _ in range(9)]
    with pytest.raises(RegistryError, match="expired"):
        service.confirm(previews[0]["batch_id"], confirmed=True)
    result = service.confirm(previews[-1]["batch_id"], confirmed=True)
    eid = result["samples"][0]["event_id"]
    assert json.loads(load_event(db, eid))["raw_log"].encode() == raw
    assert provenance(db, eid)["original_sha256"] == sha256(raw).hexdigest()
    assert verify_event(db, eid) == "verified"


def test_late_provenance_failure_rolls_back_events_and_history(active):
    client, db, group = active
    first = preview(client, group)
    one = preview(client, group, sample_ids=[first["samples"][0]["sample_id"]])
    assert confirm(client, one).status_code == 200
    rest = preview(client, group)
    assert rest["skipped"] == 1 and rest["successful"] == 2
    execute(
        db,
        """CREATE TRIGGER stop_audit BEFORE INSERT ON reprocessing_items
        BEGIN SELECT RAISE(ABORT,'no audit'); END""",
    )
    before = snapshot(db)
    assert confirm(client, rest).status_code == 503
    assert list_batches(db)["total"] == 1 and snapshot(db) == before
    execute(db, "DROP TRIGGER stop_audit")
    assert confirm(client, rest).status_code == 200
    assert list_batches(db)["total"] == 2


def test_legacy_event_without_digest_survives(active):
    client, db, group = active
    execute(db, "INSERT INTO events(event_id,event_json) VALUES ('old','{}')")
    before = snapshot(db)
    report = preview(client, group)
    assert confirm(client, report).status_code == 200
    assert snapshot(db)[0][: len(before[0])] == before[0]
    assert load_event(db, "old") == "{}"
    assert provenance(db, "old") is None
