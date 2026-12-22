"""Exercise the local HTTP API over temporary SQLite databases."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from importlib import import_module
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from logbridge.cli import main

if TYPE_CHECKING:
    from fastapi.testclient import TestClient
    from httpx import Response

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
test_client = import_module("fastapi.testclient").TestClient
create_app = import_module("logbridge.api").create_app

API = "/api/v1"
SAMPLES = Path(__file__).resolve().parents[1] / "datasets" / "samples"


@pytest.fixture
def populated_database(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> tuple[Path, list[dict[str, object]]]:
    source = tmp_path / "synthetic.log"
    records = (SAMPLES / "mixed.log").read_bytes()
    accepted_ssh = (SAMPLES / "ssh.log").read_bytes().splitlines(keepends=True)[0]
    warning_record = (
        (SAMPLES / "ufw-malformed.log").read_bytes().splitlines(keepends=True)[-1]
    )
    source.write_bytes(records + accepted_ssh + warning_record)
    database = tmp_path / "events.sqlite3"
    assert main(["parse", str(source), "--parser", "auto", "--db", str(database)]) == 1
    parsed = capsys.readouterr()
    assert parsed.err == f"logbridge: {source}:2: unrecognized format\n"
    events = [json.loads(line) for line in parsed.out.splitlines()]
    assert len(events) == 6
    return database, events


@pytest.fixture
def client(
    populated_database: tuple[Path, list[dict[str, object]]],
) -> Iterator[TestClient]:
    database, _ = populated_database
    with test_client(create_app(database), base_url="http://localhost") as client:
        yield client


def _assert_error(response: Response, status: int) -> None:
    assert response.status_code == status, response.text
    body = response.json()
    assert body.keys() == {"error"}
    assert body["error"].keys() == {"code", "message"}
    assert all(isinstance(value, str) and value for value in body["error"].values())


def test_health_and_parsers(client: TestClient) -> None:
    health = client.get(f"{API}/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "version": version("logbridge")}

    parsers = client.get(f"{API}/parsers")
    assert parsers.status_code == 200
    assert {row["parser_id"]: row["version"] for row in parsers.json()["parsers"]} == {
        "ufw": "0.1.0",
        "ssh": "0.1.2",
        "nginx": "0.1.0",
    }


def test_swagger_documentation_serves_local_assets(client: TestClient) -> None:
    docs = client.get("/docs")
    assert docs.status_code == 200
    assert "default-src 'self'" in docs.headers["content-security-policy"]
    assert "https://" not in docs.text and "http://" not in docs.text
    for name in (
        "swagger-ui.css",
        "swagger-ui-bundle.js",
        "favicon-32x32.png",
        "init.js",
    ):
        path = f"/docs/static/{name}"
        assert path in docs.text
        response = client.get(path)
        assert response.status_code == 200 and response.content
        _assert_error(client.get(path, headers={"Host": "untrusted.example"}), 400)
    initializer = client.get("/docs/static/init.js").text
    assert 'url: "/openapi.json"' in initializer
    assert "validatorUrl: null" in initializer
    for notice in ("LICENSE", "NOTICE", "swagger-ui-bundle.js.LICENSE.txt"):
        response = client.get(f"/docs/static/{notice}")
        assert response.status_code == 200 and response.content
    redirect = client.get("/redoc", follow_redirects=False)
    assert redirect.status_code == 307 and redirect.headers["location"] == "/docs"
    spec = client.get("/openapi.json").json()
    assert spec["info"]["version"] == version("logbridge")


def test_dashboard_serves_local_assets_under_the_same_host_policy(
    client: TestClient,
) -> None:
    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert "LogBridge" in dashboard.text
    assert "default-src 'self'" in dashboard.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in dashboard.headers["content-security-policy"]
    for name in (
        "app.js",
        "ui.js",
        "events.js",
        "investigate.js",
        "styles.css",
        "imports.js",
        "imports.css",
    ):
        assert client.get(f"/dashboard/static/{name}").status_code == 200
    _assert_error(client.get("/", headers={"Host": "untrusted.example"}), 400)
    paths = client.get("/openapi.json").json()["paths"]
    assert {
        "/api/v1/imports/csrf",
        "/api/v1/imports/preview",
        "/api/v1/imports/{import_id}/commit",
        "/api/v1/imports/{import_id}",
    } <= paths.keys()


def test_empty_database(tmp_path: Path) -> None:
    database = tmp_path / "empty.sqlite3"
    with closing(sqlite3.connect(database)):
        pass
    before = database.read_bytes()
    with test_client(create_app(database), base_url="http://localhost") as client:
        stats = client.get(f"{API}/stats")
        assert stats.status_code == 200
        assert stats.json() == {
            "total_events": 0,
            "by_parser": {},
            "by_event_type": {},
            "authentication": {"success": 0, "failure": 0},
            "blocked_firewall_events": 0,
            "http_status_distribution": {},
            "events_with_validation_warnings": 0,
        }
        events = client.get(f"{API}/events")
        assert events.status_code == 200
        assert events.json()["events"] == []
        assert events.json()["total"] == 0
        _assert_error(client.get(f"{API}/events/missing"), 404)
        _assert_error(client.get(f"{API}/events/missing/verify"), 404)
    assert database.read_bytes() == before


def test_stats_are_aggregated_from_real_stored_events(client: TestClient) -> None:
    stats = client.get(f"{API}/stats")
    assert stats.status_code == 200
    assert stats.json() == {
        "total_events": 6,
        "by_parser": {"ufw": 3, "ssh": 2, "nginx": 1},
        "by_event_type": {"firewall": 3, "login": 2, "http_activity": 1},
        "authentication": {"success": 1, "failure": 1},
        "blocked_firewall_events": 1,
        "http_status_distribution": {"403": 1},
        "events_with_validation_warnings": 2,
    }


def test_search_filters_pagination_and_complete_event(
    client: TestClient, populated_database: tuple[Path, list[dict[str, object]]]
) -> None:
    _, events = populated_database
    pages = []
    for offset in (0, 2, 4):
        response = client.get(f"{API}/events", params={"limit": 2, "offset": offset})
        assert response.status_code == 200
        page = response.json()
        assert (page["total"], page["limit"], page["offset"]) == (6, 2, offset)
        pages.extend(page["events"])
    assert {event["event_id"] for event in pages} == {
        event["event_id"] for event in events
    }
    # Known normalized timestamps descend. Unknown timestamps come last by ID.
    tied = sorted([events[2], events[4]], key=lambda event: str(event["event_id"]))
    assert pages[:4] == [*tied, events[3], events[0]]
    assert pages[4:] == sorted(
        [events[1], events[5]], key=lambda event: str(event["event_id"])
    )

    filtered = client.get(
        f"{API}/events",
        params={
            "parser": "ufw",
            "action": "block",
            "protocol": "tcp",
            "destination_port": 22,
        },
    )
    assert filtered.status_code == 200
    assert filtered.json()["events"] == [events[0]]
    assert filtered.json()["total"] == 1

    beyond = client.get(
        f"{API}/events", params={"parser": "nginx", "http_status": 403, "offset": 1}
    )
    assert beyond.status_code == 200
    assert beyond.json()["events"] == []
    assert beyond.json()["total"] == 1

    bounded = client.get(
        f"{API}/events",
        params={"since": "2026-12-05T10:34:56Z", "until": "2026-12-05T10:34:56Z"},
    )
    assert bounded.status_code == 200
    assert bounded.json()["events"] == tied
    assert bounded.json()["total"] == 2

    detail = client.get(f"{API}/events/{events[2]['event_id']}")
    assert detail.status_code == 200
    assert detail.json() == events[2]


def test_integrity_status_and_modified_record(
    client: TestClient, populated_database: tuple[Path, list[dict[str, object]]]
) -> None:
    database, events = populated_database
    event = events[0]
    event_id = event["event_id"]
    url = f"{API}/events/{event_id}/verify"
    before = database.read_bytes()
    verified = client.get(url)
    assert verified.status_code == 200
    assert verified.json() == {"event_id": event_id, "status": "verified"}
    assert database.read_bytes() == before

    modified = {**event, "action": "allow"}
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "UPDATE events SET event_json = ? WHERE event_id = ?",
            (json.dumps(modified), event_id),
        )
    after = database.read_bytes()
    mismatch = client.get(url)
    assert mismatch.status_code == 200
    assert mismatch.json() == {"event_id": event_id, "status": "mismatch"}
    assert client.get(f"{API}/events/{event_id}").json() == modified
    assert database.read_bytes() == after


def test_legacy_event_is_available_without_digest(tmp_path: Path) -> None:
    database = tmp_path / "legacy.sqlite3"
    event = {"event_id": "legacy-id", "parser_id": "ufw", "raw_log": "synthetic"}
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "CREATE TABLE events (event_id TEXT PRIMARY KEY, event_json TEXT)"
        )
        connection.execute(
            "INSERT INTO events VALUES (?, ?)", (event["event_id"], json.dumps(event))
        )
    before = database.read_bytes()
    with test_client(create_app(database), base_url="http://localhost") as client:
        assert client.get(f"{API}/events/legacy-id").json() == event
        assert client.get(f"{API}/events").json()["events"] == [event]
        verified = client.get(f"{API}/events/legacy-id/verify")
        assert verified.status_code == 200
        assert verified.json() == {"event_id": "legacy-id", "status": "missing_digest"}
    assert database.read_bytes() == before


@pytest.mark.parametrize(
    "params",
    [
        {"limit": 0},
        {"limit": 101},
        {"offset": -1},
        {"source_ip": "300.0.0.1"},
        {"http_status": 999},
        {"since": "2026-01-01"},
        {"db": "/var/tmp/unrelated.sqlite3"},
    ],
)
def test_invalid_search_parameters(
    client: TestClient, params: dict[str, str | int]
) -> None:
    response = client.get(f"{API}/events", params=params)
    _assert_error(response, 422)
    assert "/var/tmp/unrelated.sqlite3" not in response.text


def test_missing_events_return_json_errors(client: TestClient) -> None:
    _assert_error(client.get(f"{API}/events/no-such-id"), 404)
    _assert_error(client.get(f"{API}/events/no-such-id/verify"), 404)


def test_missing_database_is_unavailable_and_stays_missing(tmp_path: Path) -> None:
    database = tmp_path / "private-name.sqlite3"
    with test_client(create_app(database), base_url="http://localhost") as client:
        assert client.get(f"{API}/health").status_code == 200
        for endpoint in ("stats", "events", "events/some-id", "events/some-id/verify"):
            response = client.get(f"{API}/{endpoint}")
            _assert_error(response, 503)
            assert database.name not in response.text
    assert not database.exists()


def test_local_host_restriction_and_no_cors_headers(client: TestClient) -> None:
    denied = client.get(f"{API}/health", headers={"Host": "external.example"})
    _assert_error(denied, 400)

    response = client.get(
        f"{API}/health", headers={"Origin": "https://external.example"}
    )
    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers
