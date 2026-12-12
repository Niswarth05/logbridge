"""Exercise browser import boundaries with synthetic records and SQLite."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime
from hashlib import sha256
from importlib import import_module
from pathlib import Path
from threading import Barrier
from time import sleep
from typing import TYPE_CHECKING
from urllib.parse import quote

import pytest

from logbridge.cli import main
from logbridge.unknown_storage import inspect_unknown

if TYPE_CHECKING:
    from fastapi.testclient import TestClient
    from httpx import Response

pytest.importorskip("fastapi")
httpx = pytest.importorskip("httpx")
test_client = import_module("fastapi.testclient").TestClient
create_app = import_module("logbridge.api").create_app

API = "/api/v1"
IMPORTS = f"{API}/imports"
ORIGIN = "http://localhost"
SAMPLES = Path(__file__).resolve().parents[1] / "datasets" / "samples"


@pytest.fixture
def database(tmp_path: Path) -> Path:
    path = tmp_path / "events.sqlite3"
    with closing(sqlite3.connect(path)):
        pass
    return path


@pytest.fixture
def client(database: Path) -> Iterator[TestClient]:
    with test_client(create_app(database), base_url=ORIGIN) as client:
        yield client


def _csrf_headers(client: TestClient) -> dict[str, str]:
    response = client.get(f"{IMPORTS}/csrf")
    assert response.status_code == 200, response.text
    return {"Origin": ORIGIN, "X-LogBridge-CSRF": response.json()["token"]}


def _preview(
    client: TestClient,
    content: bytes,
    *,
    filename: str = "synthetic.log",
    parser: str = "auto",
    headers: dict[str, str] | None = None,
) -> Response:
    return client.post(
        f"{IMPORTS}/preview",
        params={"parser": parser},
        content=content,
        headers={
            **_csrf_headers(client),
            "Content-Type": "application/octet-stream",
            "X-LogBridge-Filename": quote(filename, safe=""),
            **(headers or {}),
        },
    )


def _commit(
    client: TestClient,
    import_id: str,
    *,
    allow_duplicate: bool = False,
    headers: dict[str, str] | None = None,
) -> Response:
    return client.post(
        f"{IMPORTS}/{import_id}/commit",
        json={"allow_duplicate": allow_duplicate},
        headers={**_csrf_headers(client), **(headers or {})},
    )


def _error(response: Response, status: int, code: str | None = None) -> None:
    assert response.status_code == status, response.text
    detail = response.json()["error"]
    assert isinstance(detail["message"], str) and detail["message"]
    if code is not None:
        assert detail["code"] == code


@pytest.mark.parametrize("parser", ["ufw", "ssh", "nginx"])
def test_preview_supports_each_explicit_parser(client: TestClient, parser: str) -> None:
    record = (SAMPLES / f"{parser}.log").read_bytes().splitlines()[0] + b"\r\n"
    response = _preview(client, record, parser=parser)
    assert response.status_code == 200, response.text
    preview = response.json()
    assert (preview["total"], preview["successful"], preview["rejected"]) == (1, 1, 0)
    assert preview["errors"] == []
    assert preview["duplicate"] is False
    assert len(preview["events"]) == 1
    entry = preview["events"][0]
    assert entry["line_number"] == 1
    assert entry["event"]["parser_id"] == parser
    assert entry["event"]["raw_log"] == record.decode("utf-8")


def test_preview_has_no_database_side_effects(tmp_path: Path) -> None:
    missing = tmp_path / "missing.sqlite3"
    with test_client(create_app(missing), base_url=ORIGIN) as client:
        response = _preview(client, (SAMPLES / "mixed.log").read_bytes())
        assert response.status_code == 200, response.text
        assert (response.json()["successful"], response.json()["rejected"]) == (4, 1)
    assert not missing.exists()


def test_import_rejections_leave_cli_discovery_unchanged(
    client: TestClient, database: Path
) -> None:
    source = SAMPLES / "mixed.log"
    assert (
        main(
            [
                "parse",
                str(source),
                "--parser",
                "auto",
                "--retain-unknown",
                "--db",
                str(database),
            ]
        )
        == 1
    )
    before = inspect_unknown(database)
    assert before["retention"]["observations"] == 1
    preview = _preview(client, source.read_bytes()).json()
    assert preview["rejected"] == 1
    assert _commit(client, preview["import_id"]).json()["committed"] == 4
    assert inspect_unknown(database) == before
    assert client.get(f"{API}/events").json()["total"] == 8


def test_mixed_batch_saves_exact_preview_and_provenance(
    client: TestClient, database: Path
) -> None:
    content = (SAMPLES / "mixed.log").read_bytes()
    filename = "../outside-λ's.log"
    before = database.read_bytes()
    response = _preview(client, content, filename=filename)
    assert response.status_code == 200, response.text
    preview = response.json()
    assert database.read_bytes() == before
    assert (preview["total"], preview["successful"], preview["rejected"]) == (5, 4, 1)
    assert preview["warnings"] > 0
    assert preview["errors"] == [{"line_number": 2, "message": "unrecognized format"}]
    entries = {item["line_number"]: item["event"] for item in preview["events"]}
    assert list(entries) == [1, 3, 4, 5]
    assert [event["parser_id"] for event in entries.values()] == [
        "ufw",
        "ssh",
        "nginx",
        "ufw",
    ]

    import_id = preview["import_id"]
    committed = _commit(client, import_id)
    assert committed.status_code == 200, committed.text
    assert (committed.json()["import_id"], committed.json()["committed"]) == (
        import_id,
        4,
    )
    assert not (database.parent.parent / "outside-λ's.log").exists()
    with closing(sqlite3.connect(database)) as connection:
        rows = {
            event_id: (payload, digest)
            for event_id, payload, digest in connection.execute(
                "SELECT event_id, event_json, sha256 FROM events"
            )
        }
    assert len(rows) == 4
    for line_number, event in entries.items():
        event_id = event["event_id"]
        payload, digest = rows[event_id]
        assert json.loads(payload) == event
        assert sha256(payload.encode("utf-8")).hexdigest() == digest
        detail = client.get(f"{API}/events/{event_id}").json()
        provenance = detail.pop("import_provenance")
        assert detail == event
        assert provenance == {
            "import_id": import_id,
            "filename": filename,
            "file_sha256": sha256(content).hexdigest(),
            "imported_at": provenance["imported_at"],
            "parser_mode": "auto",
            "successful": 4,
            "rejected": 1,
            "line_number": line_number,
        }
        assert datetime.fromisoformat(provenance["imported_at"]).utcoffset() is not None
        assert client.get(f"{API}/events/{event_id}/verify").json() == {
            "event_id": event_id,
            "status": "verified",
        }
    response = client.get(
        f"{API}/events", params={"import_id": import_id, "parser": "ssh"}
    )
    assert response.status_code == 200, response.text
    assert response.json()["events"] == [entries[3]]


def test_duplicate_file_requires_confirmation_and_retains_both_imports(
    client: TestClient,
) -> None:
    content = (SAMPLES / "nginx.log").read_bytes()
    original = _preview(client, content).json()
    initial_commit = _commit(client, original["import_id"])
    assert initial_commit.status_code == 200, initial_commit.text

    duplicate = _preview(client, content, filename="renamed.log").json()
    assert duplicate["duplicate"] is True
    duplicate_id = duplicate["import_id"]
    _error(_commit(client, duplicate_id), 409, "duplicate_file")
    assert client.get(f"{API}/events").json()["total"] == original["successful"]
    confirmed = _commit(client, duplicate_id, allow_duplicate=True)
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["committed"] == duplicate["successful"]
    assert client.get(f"{API}/events").json()["total"] == 2 * original["successful"]
    for preview in (original, duplicate):
        events = client.get(f"{API}/events", params={"import_id": preview["import_id"]})
        assert events.json()["total"] == preview["successful"]


@pytest.mark.parametrize("same_import_id", [False, True])
def test_concurrent_commits_never_duplicate_events(
    client: TestClient, same_import_id: bool
) -> None:
    content = (SAMPLES / "ssh.log").read_bytes()
    first = _preview(client, content).json()
    second = first if same_import_id else _preview(client, content).json()
    assert first["duplicate"] is False and second["duplicate"] is False
    start = Barrier(2)
    headers = _csrf_headers(client)

    def commit(import_id: str) -> Response:
        start.wait(timeout=5)
        return client.post(
            f"{IMPORTS}/{import_id}/commit",
            json={"allow_duplicate": False},
            headers=headers,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        a = executor.submit(commit, first["import_id"])
        b = executor.submit(commit, second["import_id"])
        responses = [a.result(timeout=10), b.result(timeout=10)]
    statuses = sorted(response.status_code for response in responses)
    if same_import_id:
        assert statuses in ([200, 200], [200, 409])
        for response in responses:
            if response.status_code == 409:
                _error(response, 409, "import_in_progress")
            else:
                assert response.json()["committed"] == first["successful"]
        replay = _commit(client, first["import_id"])
        assert replay.status_code == 200, replay.text
        assert replay.json()["committed"] == first["successful"]
    else:
        assert statuses == [200, 409]
        _error(
            next(response for response in responses if response.status_code == 409),
            409,
            "duplicate_file",
        )
    assert client.get(f"{API}/events").json()["total"] == first["successful"]


def test_database_failure_rolls_back_all_rows_and_preserves_preview(
    client: TestClient, database: Path, caplog: pytest.LogCaptureFixture
) -> None:
    legacy = '{"event_id":"legacy-id", "raw_log":"synthetic"}'
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "CREATE TABLE events (event_id TEXT PRIMARY KEY, event_json TEXT, sha256 TEXT)"
        )
        connection.execute(
            "INSERT INTO events VALUES (?, ?, ?)",
            ("legacy-id", legacy, sha256(legacy.encode()).hexdigest()),
        )
        connection.execute(
            """
            CREATE TRIGGER fail_second BEFORE INSERT ON events
            WHEN (SELECT COUNT(*) FROM events) >= 2
            BEGIN
                SELECT RAISE(ABORT, 'synthetic private write error');
            END
            """
        )
    response = _preview(client, (SAMPLES / "ufw.log").read_bytes())
    assert response.status_code == 200, response.text
    preview = response.json()
    failed = _commit(client, preview["import_id"])
    _error(failed, 503)
    assert "synthetic private write error" not in failed.text
    assert str(database) not in failed.text
    assert "synthetic private write error" not in caplog.text
    assert str(database) not in caplog.text
    with closing(sqlite3.connect(database)) as connection, connection:
        rows = connection.execute(
            "SELECT event_id, event_json, sha256 FROM events"
        ).fetchall()
        assert rows == [("legacy-id", legacy, sha256(legacy.encode()).hexdigest())]
        assert (
            connection.execute(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name LIKE 'event_import%'"
            ).fetchall()
            == []
        )
        connection.execute("DROP TRIGGER fail_second")
    retried = _commit(client, preview["import_id"])
    assert retried.status_code == 200, retried.text
    assert retried.json()["committed"] == preview["successful"]


def test_legacy_schema_and_cli_use_the_same_event_store(
    client: TestClient, database: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    legacy = '{"event_id":"legacy-id", "raw_log":"synthetic"}'
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "CREATE TABLE events (event_id TEXT PRIMARY KEY, event_json TEXT)"
        )
        connection.execute("INSERT INTO events VALUES (?, ?)", ("legacy-id", legacy))
    before = database.read_bytes()
    preview = _preview(client, (SAMPLES / "nginx.log").read_bytes()).json()
    assert database.read_bytes() == before
    committed = _commit(client, preview["import_id"])
    assert committed.status_code == 200, committed.text
    assert (
        client.get(f"{API}/events/legacy-id/verify").json()["status"]
        == "missing_digest"
    )
    assert client.get(f"{API}/events/legacy-id").json() == json.loads(legacy)
    assert main(["get", "legacy-id", "--db", str(database)]) == 0
    assert capsys.readouterr().out == legacy + "\n"
    event = preview["events"][0]["event"]
    assert main(["get", event["event_id"], "--db", str(database)]) == 0
    assert json.loads(capsys.readouterr().out) == event
    assert main(["verify", event["event_id"], "--db", str(database)]) == 0
    assert "verified" in capsys.readouterr().out


@pytest.mark.parametrize("declared_length", [False, True])
def test_upload_byte_limit_with_or_without_declared_length(
    database: Path, declared_length: bool
) -> None:
    consumed = 0

    async def body() -> AsyncIterator[bytes]:
        nonlocal consumed
        for _ in range(3):
            consumed += 1
            yield b"x" * 13

    async def request() -> Response:
        app = create_app(database, upload_limit=24)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=ORIGIN
        ) as client:
            csrf = (await client.get(f"{IMPORTS}/csrf")).json()["token"]
            headers = {
                "Content-Type": "application/octet-stream",
                "X-LogBridge-Filename": "synthetic.log",
                "Origin": ORIGIN,
                "X-LogBridge-CSRF": csrf,
            }
            if declared_length:
                headers["Content-Length"] = "39"
            return await client.post(
                f"{IMPORTS}/preview", content=body(), headers=headers
            )

    response = asyncio.run(request())
    _error(response, 413, "upload_too_large")
    assert consumed == (0 if declared_length else 2)
    assert database.read_bytes() == b""


@pytest.mark.parametrize(
    ("content", "headers", "status", "code"),
    [
        (b"synthetic", {"Content-Encoding": "gzip"}, 415, "unsupported_media_type"),
        (
            b"synthetic",
            {"Content-Type": "multipart/form-data"},
            415,
            "unsupported_media_type",
        ),
        (
            b"synthetic",
            {"Content-Type": "text/plain; charset=latin-1"},
            415,
            "unsupported_media_type",
        ),
        (b"synthetic", {"X-LogBridge-Filename": "%FE"}, 400, "invalid_filename"),
        (
            b"synthetic",
            {"X-LogBridge-Filename": "wrong%0Aname.log"},
            400,
            "invalid_filename",
        ),
        (b"synthetic", {"Content-Length": "-1"}, 400, "invalid_length"),
    ],
)
def test_malformed_upload_headers(
    client: TestClient, content: bytes, headers: dict[str, str], status: int, code: str
) -> None:
    _error(_preview(client, content, headers=headers), status, code)


@pytest.mark.parametrize(
    "body",
    [
        b"synthetic\xff",
        b"synthetic\x00record",
        b"PK\x03\x04\x00",
        "synthetic".encode("utf-16"),
    ],
)
def test_unsupported_encodings_and_binary_are_rejected(
    client: TestClient, body: bytes
) -> None:
    _error(_preview(client, body), 422, "invalid_upload")
    assert client.get(f"{API}/events").json()["total"] == 0


def test_invalid_parser_and_commit_options(client: TestClient) -> None:
    _error(_preview(client, b"synthetic", parser="bogus"), 422, "invalid_parser")
    preview = _preview(client, (SAMPLES / "ssh.log").read_bytes()).json()
    url = f"{IMPORTS}/{preview['import_id']}/commit"
    headers = _csrf_headers(client)
    for body in ({"allow_duplicate": "true"}, {"events": []}, [1, 2]):
        _error(client.post(url, headers=headers, json=body), 422, "invalid_parameters")
    oversized = client.post(url, headers=headers, json={"events": preview["events"]})
    _error(oversized, 413, "upload_too_large")
    malformed = client.post(
        url, headers={**headers, "Content-Type": "application/json"}, content=b"{"
    )
    _error(malformed, 422, "invalid_parameters")
    assert client.get(f"{API}/events").json()["total"] == 0


@pytest.mark.parametrize(
    ("header", "value", "code"),
    [
        ("Origin", None, "invalid_origin"),
        ("Origin", "null", "invalid_origin"),
        ("Origin", "https://untrusted.example", "invalid_origin"),
        ("Origin", "http://localhost:8001", "invalid_origin"),
        ("Origin", "http://127.0.0.1", "invalid_origin"),
        ("Sec-Fetch-Site", "cross-site", "invalid_origin"),
        ("X-LogBridge-CSRF", None, "invalid_csrf"),
        ("X-LogBridge-CSRF", "incorrect-token", "invalid_csrf"),
    ],
)
def test_state_changing_routes_reject_invalid_origin_or_csrf(
    client: TestClient, header: str, value: str | None, code: str
) -> None:
    valid = _csrf_headers(client)
    forbidden = dict(valid)
    if value is None:
        del forbidden[header]
    else:
        forbidden[header] = value
    record = (SAMPLES / "ssh.log").read_bytes()
    preview = _preview(client, record).json()
    import_url = f"{IMPORTS}/{preview['import_id']}"
    rejected = client.post(
        f"{IMPORTS}/preview",
        content=record,
        headers={
            **forbidden,
            "Content-Type": "text/plain",
            "X-LogBridge-Filename": "synthetic.log",
        },
    )
    _error(rejected, 403, code)
    assert "access-control-allow-origin" not in rejected.headers
    _error(client.post(f"{import_url}/commit", headers=forbidden, json={}), 403, code)
    _error(client.delete(import_url, headers=forbidden), 403, code)
    assert client.get(f"{API}/events").json()["total"] == 0
    assert _commit(client, preview["import_id"], headers=valid).status_code == 200


def test_html_like_log_content_is_preserved_in_json(client: TestClient) -> None:
    payload = "<script>alert('synthetic')</script><img src=x onerror=alert(1)>"
    original = (SAMPLES / "nginx.log").read_text().splitlines()[0]
    record = original.replace("LogBridge Test/1.0", payload) + "\n"
    response = _preview(client, record.encode("utf-8"), filename="<script>fixture.log")
    assert response.status_code == 200, response.text
    assert response.headers["Content-Type"].startswith("application/json")
    result = response.json()
    event = result["events"][0]["event"]
    assert event["raw_log"] == record
    assert event["user_agent"] == payload
    assert _commit(client, result["import_id"]).status_code == 200
    detail = client.get(f"{API}/events/{event['event_id']}")
    assert detail.headers["Content-Type"].startswith("application/json")
    assert detail.json()["user_agent"] == payload
    assert detail.json()["import_provenance"]["filename"] == "<script>fixture.log"


def test_abandoned_preview_expires_without_writes(database: Path) -> None:
    with test_client(create_app(database, preview_ttl=0.01), base_url=ORIGIN) as client:
        preview = _preview(client, (SAMPLES / "ssh.log").read_bytes()).json()
        sleep(0.03)
        _error(_commit(client, preview["import_id"]), 404, "preview_not_found")
    assert database.read_bytes() == b""


def test_cancelled_preview_cannot_commit(client: TestClient) -> None:
    preview = _preview(client, (SAMPLES / "ssh.log").read_bytes()).json()
    cancelled = client.delete(
        f"{IMPORTS}/{preview['import_id']}", headers=_csrf_headers(client)
    )
    assert cancelled.status_code == 204, cancelled.text
    _error(_commit(client, preview["import_id"]), 404, "preview_not_found")
    assert client.get(f"{API}/events").json()["total"] == 0


def test_preview_capacity_is_released_when_cancelled(client: TestClient) -> None:
    content = (SAMPLES / "ssh.log").read_bytes()
    pending = [_preview(client, content) for _ in range(8)]
    assert all(response.status_code == 200 for response in pending)
    _error(_preview(client, content), 429, "import_capacity")
    first = pending[0].json()["import_id"]
    assert (
        client.delete(f"{IMPORTS}/{first}", headers=_csrf_headers(client)).status_code
        == 204
    )
    assert _preview(client, content).status_code == 200


def test_all_rejected_records_cannot_commit(client: TestClient) -> None:
    response = _preview(client, b"unknown format\n")
    assert response.status_code == 200, response.text
    preview = response.json()
    assert (preview["total"], preview["successful"], preview["rejected"]) == (1, 0, 1)
    _error(_commit(client, preview["import_id"]), 422, "no_successful_records")
    assert client.get(f"{API}/events").json()["total"] == 0


def test_record_preview_and_diagnostics_are_bounded(client: TestClient) -> None:
    line = (SAMPLES / "nginx.log").read_bytes().splitlines(keepends=True)[0]
    response = _preview(
        client, b"x" * (64 * 1024 + 1) + b"\n" + line * 32 + b"unknown\n" * 110
    )
    assert response.status_code == 200, response.text
    preview = response.json()
    assert (preview["total"], preview["successful"], preview["rejected"]) == (
        143,
        32,
        111,
    )
    assert 0 < len(preview["events"]) <= 20
    assert preview["events"][0]["line_number"] == 2
    assert 0 < len(preview["errors"]) <= 100
    assert preview["errors"][0]["line_number"] == 1
    assert "64 KiB" in preview["errors"][0]["message"]
    committed = _commit(client, preview["import_id"])
    assert committed.status_code == 200, committed.text
    assert committed.json()["committed"] == 32


def test_record_count_limit(client: TestClient) -> None:
    _error(_preview(client, b"unknown\n" * 10_001), 413, "import_too_large")
