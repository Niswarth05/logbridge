"""Parser Studio must read a single bounded snapshot and never disclose literals by default."""

import json
from datetime import UTC, datetime
from importlib import import_module
from pathlib import Path

import pytest

from logbridge import unknown_queries
from logbridge.cli import main
from logbridge.collector_storage import (
    load_udp_provenance,
    open_udp_database,
    save_udp_event,
)
from logbridge.parsers.ufw import UfwParser
from logbridge.storage import load_event_with_digest, verify_event

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
create_app = import_module("logbridge.api").create_app
client_class = import_module("fastapi.testclient").TestClient
BASE = "/api/v1/unknown/groups"
SAMPLES = Path(__file__).resolve().parents[1] / "datasets/samples"


def retain(db, source, *args):
    assert (
        main(
            [
                "parse",
                str(source),
                "--db",
                str(db),
                "--parser",
                "auto",
                "--retain-unknown",
                *args,
            ]
        )
        == 1
    )


@pytest.fixture
def db(tmp_path):
    return tmp_path / "studio.sqlite3"


@pytest.fixture
def client(db):
    with client_class(create_app(db), base_url="http://127.0.0.1") as browser:
        yield browser


def get(client, suffix="", status=200):
    response = client.get(BASE + suffix)
    assert response.status_code == status, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    assert "access-control-allow-origin" not in response.headers
    return response.json()


def test_discovery_fixture_read_only(db, client, capsys):
    assert (
        main(
            ["parse", str(SAMPLES / "nginx.log"), "--parser", "nginx", "--db", str(db)]
        )
        == 0
    )
    event = json.loads(capsys.readouterr().out.splitlines()[0])
    payload = (SAMPLES / "ufw.log").read_bytes().splitlines(keepends=True)[0]
    prior = UfwParser().parse(payload.decode())
    eid = str(prior.event_id)
    with open_udp_database(db) as connection:
        save_udp_event(
            connection,
            prior,
            payload=payload,
            sender_ip="127.0.0.1",
            sender_port=23122,
            received_at=datetime.now(UTC),
        )
    historical = load_event_with_digest(db, eid)
    peer = load_udp_provenance(db, eid)
    assert peer and historical and historical[1]
    retain(db, SAMPLES / "advanced-discovery.txt")
    assert capsys.readouterr().err.count("unrecognized format") == 11
    snapshot = db.read_bytes()
    listing = get(client)
    assert listing["total"] == listing["group_count"] == 4
    assert (
        listing["retention"]["observations"]
        == listing["retention"]["retained_samples"]
        == 11
    )
    assert listing["retention"]["evicted_samples"] == 0
    suggested = unresolved = 0
    for group in listing["groups"]:
        link = "/" + group["group_id"]
        assert group["analysis_status"] == "inferred" and group["layout"] == "key_value"
        assert group["distinct_samples"] == 2
        detail = get(client, link)
        assert detail["duplicate_samples"] == group["occurrences"] - 2
        analysis = get(client, link + "/analysis")
        decisions = get(client, link + "/suggestions")
        assert (
            detail["revision"]
            == analysis["revision"]
            == decisions["revision"]
            == group["revision"]
        )
        assert [f["position"] for f in analysis["fields"]] == list(
            range(detail["field_count"])
        )
        assert all(
            row["types"] and row["support"] == 2
            for row in decisions["suggested"] + decisions["unresolved"]
        )
        suggested += len(decisions["suggested"])
        unresolved += len(decisions["unresolved"])
        for item in decisions["suggested"]:
            if item["target"] == "original_timestamp":
                assert item["evidence"]["normalized_timestamp_eligible"] == (
                    "HTTP_STATUS" in analysis["key_support"]
                )
        safe = json.dumps([listing, detail, analysis, decisions])
        for value in (
            "raw_record",
            "stable_literal",
            "sender_ip",
            "192.0.2.",
            "advanced-discovery.txt",
            "DENY",
            "51234",
        ):
            assert value not in safe
        page = get(client, link + "/samples?limit=1")
        assert len(page["samples"]) == 1 and page["total"] == group["retained_samples"]
        assert (
            page["samples"][0]["raw_record"]
            in (SAMPLES / "advanced-discovery.txt").read_text()
        )
        assert (
            get(client, link + "/samples?limit=1&offset=1")["samples"]
            != page["samples"]
        )
        assert not get(client, link + "/samples?offset=500")["samples"]
    assert (suggested, unresolved) == (12, 3)
    assert verify_event(db, event["event_id"]) == "verified"
    assert load_udp_provenance(db, eid) == peer
    assert load_event_with_digest(db, eid) == historical
    assert verify_event(db, eid) == "verified"
    assert db.read_bytes() == snapshot


def test_pagination_search_and_summary_reuse(db, client, monkeypatch):
    retain(db, SAMPLES / "advanced-discovery.txt")
    calls = []
    original = unknown_queries.analyze_page

    def trace(page):
        calls.append(page["group"]["group_id"])
        return original(page)

    monkeypatch.setattr(unknown_queries, "analyze_page", trace)
    first = get(client, "?limit=2")
    assert len(calls) == 2
    assert get(client, "?limit=2") == first and len(calls) == 2
    second = get(client, "?limit=2&offset=2")
    assert len(calls) == 4
    assert first["groups"] + second["groups"] == get(client)["groups"]
    selected = get(client, "?q=" + calls[0][5:20].upper())
    assert (
        selected["group_count"] == 4
        and selected["total"] == 1
        and selected["groups"] == first["groups"][:1]
    )
    assert not get(client, "?q=zzz")["groups"]
    assert not get(client, "?offset=100")["groups"]
    assert len(calls) == 4


def test_revision_on_eviction_and_removal(db, client, tmp_path):
    source = tmp_path / "a.txt"
    source.write_text("SRC=192.0.2.1\nSRC=192.0.2.2\n")
    retain(db, source, "--unknown-samples-per-group", "2")
    first = get(client)["groups"][0]
    link = "/" + first["group_id"]
    source.write_text("SRC=192.0.2.2\n")
    retain(db, source, "--unknown-samples-per-group", "2")
    group = get(client)["groups"][0]
    assert (
        group["revision"] != first["revision"]
        and group["analysis_status"] == "insufficient_evidence"
    )
    for part in ("", "/samples", "/analysis", "/suggestions"):
        assert (
            get(client, link + part + "?revision=" + first["revision"], 409)["error"][
                "code"
            ]
            == "samples_changed"
        )
    assert (
        get(client, link + "/suggestions")["unresolved"][0]["reason"]
        == "insufficient_evidence"
    )
    source.write_text("other=word\n")
    retain(db, source, "--unknown-max-groups", "1")
    listed = get(client)
    assert (
        listed["retention"]["evicted_groups"] == 1
        and listed["retention"]["evicted_samples"] == 3
    )
    for part in ("", "/samples", "/analysis", "/suggestions"):
        assert get(client, link + part, 404)["error"]["code"] == "group_not_found"


def test_sensitive_literals_and_long_records(db, client, tmp_path):
    value = "<img/src=x/onerror=alert(1)>"
    key = "A" * 64
    raw = f"{key}={value} NOTE={'z' * 63000} SRC=192.0.2."
    source = tmp_path / "private.log"
    source.write_text(raw + "1\n" + raw + "2\n")
    retain(db, source)
    listing = get(client)
    link = "/" + listing["groups"][0]["group_id"]
    assert get(client, link + "/analysis")["fields"][0]["key"] == key
    for payload in [
        listing,
        *(get(client, link + p) for p in ("", "/analysis", "/suggestions")),
    ]:
        serialized = json.dumps(payload)
        assert all(
            s not in serialized
            for s in (value, "private.log", "zzzz", "stable_literal", "192.0.2.")
        )
    assert get(client, link + "/samples")["samples"][0]["raw_record"] == raw + "2\n"


def test_empty_unavailable_and_invalid_requests(db, client):
    missing = get(client, status=503)
    assert not db.exists() and str(db) not in json.dumps(missing)
    db.touch()
    assert (
        get(client)["group_count"] == 0
        and get(client, "?q=abcd")["retention"]["observations"] == 0
    )
    assert get(client, "/missing", 404)["error"]["code"] == "group_not_found"
    for query in (
        "?limit=0",
        "?limit=21",
        "?offset=-1",
        "?offset=9223372036854775808",
        "?db=private",
        "?q=%3Cscript%3E",
        "/bad/samples?limit=5",
        "/bad/analysis?raw=true",
        "/bad/suggestions?revision=bad",
    ):
        assert get(client, query, 422)["error"]["code"] == "invalid_parameters"
    assert client.post(BASE).status_code == 405
    assert client.get(BASE, headers={"Host": "example.org"}).status_code == 400
    assert db.read_bytes() == b""
    db.write_bytes(b"private records, bad SQLite")
    assert "private" not in json.dumps(get(client, status=503))


def test_malformed_storage_is_sanitized(client, db, monkeypatch):
    retain(db, SAMPLES / "advanced-discovery.txt")
    group = get(client)["groups"][0]

    def broken(_page, **kwargs):
        raise ValueError("private database path and raw log")

    monkeypatch.setattr(unknown_queries, "analyze_page", broken)
    response = get(client, "/" + group["group_id"] + "/suggestions", 500)
    assert response == {
        "error": {
            "code": "internal_error",
            "message": "Unable to complete the request.",
        }
    }


def test_variant_revision_and_privacy(client, db, tmp_path):
    source = tmp_path / "private.log"
    source.write_text(
        "LAB id=1 count=2\nLAB id=2 count=3\nLAB id=1 count=3 extra=secret\n"
    )
    args = ("--unknown-retention", "representative", "--unknown-samples-per-group", "2")
    retain(db, source, *args)
    group = next(row for row in get(client)["groups"] if row["occurrences"] == 2)
    route = "/" + group["group_id"] + "/variants"
    before = db.read_bytes()
    result = get(client, route + "?revision=" + group["revision"])
    assert result["families"][0]["distinct"] == 3
    assert not any(
        text in json.dumps(result)
        for text in ("private.log", "secret", "LAB", "raw_record")
    )
    get(client, "/missing/variants", 404)
    assert db.read_bytes() == before
    source.write_text("LAB id=4 count=5\n")
    retain(db, source, *args)
    get(client, route + "?revision=" + group["revision"], 409)
    assert get(client, route)["evictions"] == 1
