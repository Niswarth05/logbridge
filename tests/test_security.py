"""Offline boundary checks with synthetic data and disposable local files."""

import json
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from importlib import import_module
from pathlib import Path
from stat import S_IMODE

import pytest

from logbridge.cli import main
from logbridge.collector_storage import open_tcp_database, open_udp_database
from logbridge.imports import ImportService
from logbridge.parsers.definition import DefinitionError, parse_definition
from logbridge.records import MAX_RECORD_BYTES
from logbridge.storage import (
    connect_read_only,
    insert_event,
    open_event_database,
    verify_event,
)
from logbridge.unknown_storage import RetentionPolicy, UnknownStore

ORIGIN = "http://127.0.0.1"
API = "/api/v1"
LOG = b"[UFW BLOCK] SRC=192.0.2.10\n"


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
@pytest.mark.parametrize(
    "opener", [open_event_database, open_udp_database, open_tcp_database]
)
def test_private_creation_journal_and_existing_mode(tmp_path, opener):
    path = tmp_path / "events #1.sqlite3"
    old = os.umask(0)
    try:
        with opener(path) as db:
            assert S_IMODE(path.stat().st_mode) == 0o600
            assert db.execute("PRAGMA foreign_keys").fetchone() == (1,)
            assert db.execute("PRAGMA synchronous").fetchone()[0] >= 2
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO events VALUES ('demo','{}',NULL)")
            assert not Path(str(path) + "-journal").stat().st_mode & 0o077
            db.rollback()
            assert db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
            insert_event(db, "demo", "{}")
            for suffix in ("-wal", "-shm"):
                assert not Path(str(path) + suffix).stat().st_mode & 0o077
    finally:
        os.umask(old)
    assert verify_event(path, "demo") == "verified"
    path.chmod(0o640)
    with opener(path):
        assert S_IMODE(path.stat().st_mode) == 0o640
    with (
        closing(connect_read_only(path)) as db,
        pytest.raises(sqlite3.OperationalError),
    ):
        db.execute("DELETE FROM events")


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
def test_private_import_and_display_only_filename(tmp_path):
    path = tmp_path / "private.db"
    service = ImportService(path)
    label = str(tmp_path / "synthetic.log")
    preview = service.preview(LOG, label, "auto")
    assert not path.exists()
    service.commit(preview["import_id"], allow_duplicate=False)
    assert not Path(label).exists()
    assert S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("selection", ["auto", "ufw"])
def test_oversized_builtin_record_skipped_as_one_and_preserves_next(
    tmp_path, capsys, selection
):
    source = tmp_path / "synthetic.log"
    source.write_bytes(
        b"[UFW BLOCK] NOTE=private" + b"x" * (MAX_RECORD_BYTES * 3) + b"\n" + LOG
    )
    assert main(["parse", str(source), "--parser", selection]) == 1
    out = capsys.readouterr()
    assert out.err.count("\n") == 1 and ":1: record exceeds" in out.err
    assert "private" not in out.err
    assert json.loads(out.out)["raw_log"] == LOG.decode()


def test_terminal_controls_do_not_change_piped_json_or_digests(
    tmp_path, monkeypatch, capsys
):
    path = tmp_path / "db"
    body = json.dumps({"raw_log": "test\u202esynthetic\u009b"}, ensure_ascii=False)
    with open_event_database(path) as db:
        insert_event(db, "id", body)
    assert main(["get", "id", "--db", str(path)]) == 0
    assert capsys.readouterr().out == body + "\n"
    with monkeypatch.context() as patch:
        patch.setattr("sys.stdout.isatty", lambda: True)
        assert main(["get", "id", "--db", str(path)]) == 0
        shown = capsys.readouterr().out
    assert "\u202e" not in shown and "\u009b" not in shown
    assert json.loads(shown) == json.loads(body)
    assert verify_event(path, "id") == "verified"


@pytest.mark.parametrize("schema", [1, 2])
def test_unapproved_operations_and_duplicate_definition_keys(schema):
    path = (
        Path(__file__).resolve().parents[1]
        / "datasets/samples/declarative/definitions/lab-firewall.json"
    )
    definition = json.loads(path.read_bytes())
    if schema == 2:
        definition["schema_version"] = 2
        definition["detect"] = {"mode": "explicit"}
        definition["extract"].update(kind="csv", headers=[])
        for mapping in definition["mappings"]:
            mapping["required"] = True
    payload = json.dumps(definition).encode()
    parse_definition(payload)
    with pytest.raises(DefinitionError):
        parse_definition(
            json.dumps({**definition, "expression": "unapproved"}).encode()
        )
    with pytest.raises(DefinitionError, match="duplicate"):
        parse_definition(b'{"schema_version":1,' + payload[1:])


@pytest.fixture
def client(tmp_path):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    factory = import_module("fastapi.testclient").TestClient
    app = import_module("logbridge.api").create_app(tmp_path / "events.db")
    with factory(app, base_url=ORIGIN) as session:
        yield session


def mutation_headers(client):
    token = client.get(API + "/imports/csrf").json()["token"]
    return {
        "Origin": ORIGIN,
        "X-LogBridge-CSRF": token,
        "Content-Type": "application/json",
    }


def test_all_mutation_routes_reject_cross_origin_and_missing_token(client, tmp_path):
    routes = client.get("/openapi.json").json()["paths"]
    fields = dict(
        group_id="example",
        action="activate",
        parser_id="demo",
        observed_ip="127.0.0.1",
        transport="udp",
        import_id="demo",
        batch_id="demo",
    )
    headers = mutation_headers(client)
    tested = set()
    for template, methods in routes.items():
        for method in methods.keys() & {"post", "put", "patch", "delete"}:
            url = template.format(**fields)
            for override in (
                {"Origin": "https://other.invalid"},
                {"Sec-Fetch-Site": "cross-site"},
                {"X-LogBridge-CSRF": ""},
            ):
                r = client.request(method.upper(), url, headers=headers | override)
                assert r.status_code == 403, (url, r.text)
                assert r.headers["cache-control"] == "no-store"
            assert (
                client.request(
                    method.upper(), url, headers={"Origin": ORIGIN}
                ).status_code
                == 403
            )
            tested.add(template.split("/")[3])
    assert tested == {"imports", "sources", "unknown", "registry", "reprocessing"}
    assert not (tmp_path / "events.db").exists()


@pytest.mark.parametrize(
    "route",
    [
        "/",
        "/docs",
        "/openapi.json",
        "/dashboard/static/app.js",
        "/docs/static/init.js",
        API + "/stats",
        API + "/imports/csrf",
        API + "/events/absent",
        "/absent",
    ],
)
def test_browser_protection_on_success_and_errors(client, route):
    response = client.get(route)
    assert response.status_code in (200, 404, 503)
    headers = response.headers
    assert headers["cache-control"] == "no-store"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert headers["x-frame-options"] == "DENY"
    assert "camera=()" in headers["permissions-policy"]
    csp = headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "script-src 'self'" in csp
    assert "unsafe-inline" not in csp


def test_sensitive_reads_and_invalid_queries(client):
    for url in (
        "/events",
        "/stats",
        "/sources",
        "/imports/csrf",
        "/unknown/groups",
        "/collections/stats",
    ):
        assert (
            client.get(API + url, headers={"Origin": "http://localhost:81"}).status_code
            == 403
        )
    assert (
        client.get(API + "/stats", headers={"Host": "localhost:65536"}).status_code
        == 400
    )
    assert client.get(API + "/events?limit=1&limit=2").status_code == 422
    assert client.get(API + "/events?q=" + "z" * 8192).status_code == 414
    assert client.put(API + "/events").status_code == 405
    assert client.get(API + "/imports/preview").status_code == 405


def test_strict_mutation_shapes(client):
    headers = mutation_headers(client)
    path = API + "/imports/id"
    for method, url, body, status in (
        (
            "POST",
            path + "/commit",
            '{"allow_duplicate":false,"allow_duplicate":true}',
            422,
        ),
        ("PATCH", API + "/sources/tcp/127.0.0.1", '{"label":null,"label":"test"}', 422),
        ("PATCH", API + "/sources/tcp/127.0.0.1?extra=1", '{"label":"test"}', 422),
        ("POST", path + "/commit?extra=1", "{}", 422),
        ("DELETE", path, "{}", 413),
        ("POST", API + "/imports/preview?extra=1", "", 422),
        ("POST", API + "/imports/id/commit", " " * 1025, 413),
    ):
        response = client.request(method, url, content=body, headers=headers)
        assert response.status_code == status, (url, response.text)
    assert (
        client.post(
            path + "/commit", content="{}", headers=headers | {"Content-Length": "9"}
        ).status_code
        == 400
    )


def test_static_files_are_explicit_and_cannot_include_databases(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    api = import_module("logbridge.api")
    for directory in (tmp_path / "dashboard", tmp_path / "swagger_ui"):
        directory.mkdir()
        (directory / "unlisted.js").write_text("synthetic-private")
    db = tmp_path / "dashboard" / "events.sqlite3"
    with open_event_database(db) as conn:
        insert_event(conn, "hidden", '{"raw_log":"synthetic-private"}')
    (tmp_path / "dashboard" / "ui.js").symlink_to(db)
    monkeypatch.setattr(api, "_PACKAGE", tmp_path)
    with import_module("fastapi.testclient").TestClient(
        api.create_app(db), base_url=ORIGIN
    ) as session:
        for url in (
            "/dashboard/static/events.sqlite3",
            "/dashboard/static/ui.js",
            "/dashboard/static/unlisted.js",
            "/docs/static/unlisted.js",
        ):
            response = session.get(url)
            assert (
                response.status_code == 404
                and b"synthetic-private" not in response.content
            )


def test_unexpected_failure_is_sanitized_and_not_logged(
    client, monkeypatch, caplog, tmp_path
):
    def broken(_path):
        raise RuntimeError(f"synthetic-private {tmp_path}")

    monkeypatch.setattr("logbridge.api.event_statistics", broken)
    r = client.get(API + "/stats")
    assert r.status_code == 500 and r.json()["error"]["code"] == "internal_error"
    assert r.headers["cache-control"] == "no-store"
    assert (
        str(tmp_path) not in r.text + caplog.text
        and "synthetic-private" not in r.text + caplog.text
    )


def test_corrupt_sample_is_not_used_as_studio_evidence(client, tmp_path):
    path = tmp_path / "events.db"
    with open_event_database(path) as db:
        store = UnknownStore(db, RetentionPolicy())
        store.retain(
            b"LAB peer=192.0.2.1", received_at=datetime.now(UTC), source_type="file"
        )
        group = db.execute("SELECT group_id FROM unknown_groups").fetchone()[0]
        with db:
            db.execute(
                "UPDATE unknown_samples SET raw_record=?", (b"synthetic-private",)
            )
    before = path.read_bytes()
    for suffix in ("", "/analysis", "/suggestions", "/samples", "/variants"):
        response = client.get(API + "/unknown/groups/" + group + suffix)
        assert (
            response.status_code == 409
            and response.json()["error"]["code"] == "sample_integrity"
        )
        assert "synthetic-private" not in response.text
    assert path.read_bytes() == before


def test_representative_eviction_rolls_back_on_corrupt_sample(tmp_path):
    with open_event_database(tmp_path / "db") as db:
        policy = RetentionPolicy(samples_per_group=1, strategy="representative")
        store = UnknownStore(db, policy)
        now = datetime.now(UTC)
        for _ in range(2):
            store.retain(b"LAB peer=192.0.2.1\r\n", received_at=now, source_type="file")
        # Even a warm profile cache must not mask a changed stored digest.
        with db:
            db.execute("UPDATE unknown_samples SET sha256='damaged'")
        before = list(db.iterdump())
        with pytest.raises(sqlite3.DatabaseError, match="integrity"):
            store.retain(b"LAB peer=192.0.2.2\n", received_at=now, source_type="file")
        assert not db.in_transaction
        assert list(db.iterdump()) == before
