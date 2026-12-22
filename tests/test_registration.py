"""Transactional approvals with real discovery records and isolated databases."""

import json
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
from importlib import import_module
from pathlib import Path

import pytest

from logbridge.cli import main
from logbridge.parsers.registry import PARSERS, UnrecognizedFormat, record_parser
from logbridge.registry_storage import list_registered
from logbridge.storage import verify_event

ROOT = Path(__file__).resolve().parents[1] / "datasets/samples"
SOURCE = ROOT / "advanced-discovery.txt"
BASE = "/api/v1/registry"
ORIGIN = "http://127.0.0.1"


def retain(db):
    assert (
        main(
            [
                "parse",
                str(SOURCE),
                "--parser",
                "auto",
                "--db",
                str(db),
                "--retain-unknown",
            ]
        )
        == 1
    )


@pytest.fixture
def studio(tmp_path, capsys):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    db = tmp_path / "events.db"
    assert (
        main(["parse", str(ROOT / "nginx.log"), "--parser", "nginx", "--db", str(db)])
        == 0
    )
    event = json.loads(capsys.readouterr().out.splitlines()[0])
    retain(db)
    capsys.readouterr()
    registry = PARSERS.copy()
    app = import_module("logbridge.api").create_app(db)
    with import_module("fastapi.testclient").TestClient(app, base_url=ORIGIN) as client:
        client.headers.update(
            {
                "Origin": ORIGIN,
                "X-LogBridge-CSRF": client.get("/api/v1/imports/csrf").json()["token"],
            }
        )
        yield client, db
    assert PARSERS == registry
    assert verify_event(db, event["event_id"]) == "verified"


def draft(
    client, version="1.0.0", key="SPT", name="demo", weak=False, event_type="example"
):
    base = "/api/v1/unknown/groups"
    group = next(
        g for g in client.get(base).json()["groups"] if key in g["key_preview"]
    )
    path = base + "/" + group["group_id"]
    report = client.get(path + "/suggestions").json()
    rule = report["detection"]
    data = {
        "revision": report["revision"],
        "mappings": [
            {k: f[k] for k in ("position", "key", "target")}
            for f in report["suggested"]
        ],
        "settings": {
            "parser_id": name,
            "name": "Synthetic",
            "version": version,
            "category": "network",
            "event_type": event_type,
            "source_type": "lab",
            "prefix": rule["prefix"],
            "contains": [" DST=", " PROTO="] if weak else rule["contains"],
            "confirm_metadata": True,
            "confirm_detection": True,
        },
    }
    generated = client.post(path + "/generate-parser", json=data).json()
    data["definition_sha256"] = generated["definition_sha256"]
    test = client.post(path + "/test-parser", json=data).json()
    data.update(
        approved=True,
        acknowledge_semantic_risk=True,
        review_token=test.get("review_token"),
    )
    return path + "/register-parser", data, generated["definition"]


def register(client, version="1.0.0", **kwargs):
    path, data, _ = draft(client, version, **kwargs)
    return client.post(path, json=data)


def snapshot(db):
    with closing(sqlite3.connect(db)) as connection:
        return [
            connection.execute("SELECT * FROM " + table + " ORDER BY rowid").fetchall()
            for table in (
                "events",
                "unknown_samples",
                "unknown_groups",
                "unknown_retention",
            )
        ]


def test_archive_round_trip(studio, tmp_path, capsys):
    client, db = studio
    prior = snapshot(db)
    assert client.get(BASE).json()["total"] == 0
    path, data, definition = draft(client)
    data["notes"] = "Reviewed synthetic firewall <script>"
    result = client.post(path, json=data)
    assert result.status_code == 200, result.text
    assert not result.json()["active"] and not result.json()["replayed"]
    assert client.post(path, json=data).json()["replayed"]
    assert client.post(path, json={**data, "notes": "new"}).status_code == 409
    assert register(client).status_code == 409
    assert register(client, "1.1.0").status_code == 200
    assert snapshot(db) == prior
    before = db.read_bytes()
    assert (
        client.get(BASE + "?limit=1&offset=1").json()["parsers"][0]["version"]
        == "1.0.0"
    )
    assert client.get(BASE + "?limit=51").status_code == 422
    info = client.get(BASE + "/demo/1.0.0").json()
    assert info["approval_status"] == "approved" and info["notes"] == data["notes"]
    assert info["group_id"] in path and info["revision"] == data["revision"]
    assert info["test_summary"]["passed"] and info["origin"] == "parser_studio"
    assert [a["action"] for a in info["history"]] == ["approved", "registered"]
    assert all(
        a["result"] == "success" and a["occurred_at"].endswith("+00:00")
        for a in info["history"]
    )
    assert "192.0.2." not in json.dumps(info) and "review_token" not in info
    assert info["definition"] == definition
    payload = (json.dumps(definition, indent=2) + "\n").encode()
    assert client.get(BASE + "/demo/1.0.0/export").content == payload
    assert sha256(payload).hexdigest() == info["definition_sha256"]
    assert client.get(BASE + "/demo/1.0.0/verify").json()["verified"]
    assert client.get(BASE + "/demo/missing").status_code == 404
    assert main(["registry", "list", "--db", str(db)]) == 0
    assert json.loads(capsys.readouterr().out)["total"] == 2
    args = ["demo", "1.0.0", "--db", str(db)]
    for command in ("show", "verify"):
        assert main(["registry", command, *args]) == 0
        assert (
            json.loads(capsys.readouterr().out)["definition_sha256"]
            == info["definition_sha256"]
        )
    dest = tmp_path / "definition.json"
    assert main(["registry", "export", *args, "--output", str(dest)]) == 0
    if os.name == "posix":
        assert dest.stat().st_mode & 0o777 == 0o600
    assert main(["registry", "export", *args, "--output", str(dest)]) == 1
    assert dest.read_bytes() == payload and main(["parser", "validate", str(dest)]) == 0
    with pytest.raises(UnrecognizedFormat):
        record_parser("auto")(SOURCE.read_text().splitlines()[0])
    assert db.read_bytes() == before


def test_warning_and_notes(studio):
    client, _ = studio
    path, data, _ = draft(client, key="AUTH_RESULT")
    assert client.post(path, json=data).json()["error"]["code"] == "warnings_required"
    data["acknowledge_warnings"] = True
    assert client.post(path, json={**data, "notes": "x" * 1001}).status_code == 422
    saved = client.post(path, json=data).json()
    assert saved["test_summary"]["warnings"] and saved["warnings_acknowledged"]


def test_forgery_and_stale(studio):
    client, db = studio
    path, data, _ = draft(client)
    before = db.read_bytes()
    for extra in (
        {"approved": False},
        {"approved": 1},
        {"approved_by": "admin"},
        {"test_summary": {"passed": True}},
        {"definition": {}},
        {"review_token": "forged"},
        {"review_token": data["review_token"][:-2] + "xy"},
        {"settings": {**data["settings"], "parser_id": "ssh"}},
        {"mappings": data["mappings"][:-1]},
    ):
        assert client.post(path, json={**data, **extra}).status_code == 422
    bad = data["review_token"].split(".")
    bad[2] = "a" * 64
    assert (
        client.post(path, json={**data, "review_token": ".".join(bad)}).json()["error"][
            "code"
        ]
        == "invalid_review"
    )
    assert (
        client.post(path, json={**data, "definition_sha256": "0" * 64}).status_code
        == 409
    )
    assert (
        client.post(
            path, json={**data, "settings": {**data["settings"], "version": "1.1"}}
        ).status_code
        == 409
    )
    for key, value, status in (
        ("Host", "external.invalid", 400),
        ("Origin", "http://external.invalid", 403),
        ("Sec-Fetch-Site", "cross-site", 403),
        ("X-LogBridge-CSRF", "wrong", 403),
    ):
        assert client.post(path, json=data, headers={key: value}).status_code == status
        if key != "X-LogBridge-CSRF":
            assert client.get(BASE, headers={key: value}).status_code == status
    assert (
        client.post(
            path, content=b"x" * 16385, headers={"Content-Type": "application/json"}
        ).status_code
        == 413
    )
    assert db.read_bytes() == before
    retain(db)
    assert client.post(path, json=data).json()["error"]["code"] == "samples_changed"
    assert list_registered(db)["total"] == 0


def test_collision_and_failed_controls(studio):
    client, db = studio
    path, other, _ = draft(client, name="other")
    _, weak, _ = draft(client, weak=True)
    assert weak["review_token"] is None
    weak["review_token"] = other["review_token"]
    assert client.post(path, json=weak).json()["error"]["code"] == "detection_collision"
    assert register(client).status_code == 200
    assert (
        client.post(path, json=other).json()["error"]["code"] == "detection_collision"
    )
    assert draft(client, name="other")[1]["review_token"] is None
    assert list_registered(db)["total"] == 1


def test_concurrent_approval(studio):
    client, db = studio
    path, data, _ = draft(client)
    _, second, _ = draft(client)

    def submit(body):
        return client.post(path, json=body).status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(submit, [data, second]))
    assert sorted(results) == [200, 409]
    winner = (data, second)[results.index(200)]
    assert client.post(path, json=winner).json()["replayed"]
    assert list_registered(db)["total"] == 1
    assert len(client.get(BASE + "/demo/1.0.0").json()["history"]) == 2


def test_rollback_and_tamper(studio, tmp_path):
    client, db = studio
    assert register(client).status_code == 200
    path, data, _ = draft(client, "2.0.0")
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("""CREATE TRIGGER fail_audit BEFORE INSERT ON parser_audit
            WHEN NEW.action='registered' BEGIN SELECT RAISE(ABORT,'synthetic failure'); END""")
        assert client.post(path, json=data).status_code == 503
        for table in ("registered_parsers", "parser_approvals", "parser_audit"):
            assert (
                conn.execute(
                    "SELECT count(*) FROM " + table + " WHERE version='2.0.0'"
                ).fetchone()[0]
                == 0
            )
        conn.execute("DROP TRIGGER fail_audit")
        assert client.post(path, json=data).status_code == 200
        with conn:
            conn.execute(
                "UPDATE registered_parsers SET definition=? WHERE version='1.0.0'",
                (b"{",),
            )
    assert not client.get(BASE + "/demo/1.0.0/verify").json()["verified"]
    assert client.get(BASE + "/demo/1.0.0/export").status_code == 409
    assert main(["registry", "verify", "demo", "1.0.0", "--db", str(db)]) == 1
    dest = tmp_path / "bad.json"
    assert (
        main(
            [
                "registry",
                "export",
                "demo",
                "1.0.0",
                "--db",
                str(db),
                "--output",
                str(dest),
            ]
        )
        == 1
    )
    assert not dest.exists()


def test_legacy_read_only(tmp_path):
    db = tmp_path / "old.db"
    assert main(["registry", "list", "--db", str(db)]) == 1 and not db.exists()
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE TABLE events(event_id TEXT PRIMARY KEY,event_json TEXT)")
    before = db.read_bytes()
    assert list_registered(db)["total"] == 0
    assert main(["registry", "show", "none", "1", "--db", str(db)]) == 1
    assert db.read_bytes() == before


def test_expired_review_and_retest_failure(studio, monkeypatch):
    from logbridge import registration

    client, db = studio
    path, data, _ = draft(client)
    before = db.read_bytes()
    issued = int(data["review_token"].partition(".")[0])
    with monkeypatch.context() as scoped:
        scoped.setattr(registration.time, "time", lambda: issued + 901)
        assert client.post(path, json=data).json()["error"]["code"] == "invalid_review"

    run_tests = registration.run_parser_tests

    def failed(*args, **kwargs):
        return {**run_tests(*args, **kwargs), "passed": False, "parse_failures": 1}

    monkeypatch.setattr(registration, "run_parser_tests", failed)
    assert client.post(path, json=data).json()["error"]["code"] == "tests_failed"
    assert db.read_bytes() == before


def test_changed_controls_and_replayed_concurrent_request(studio):
    client, db = studio
    path, data, _ = draft(client)
    with closing(sqlite3.connect(db)) as conn, conn:
        # Change the control evidence consistently to exercise review binding.
        control = b"Other synthetic control"
        conn.execute(
            "UPDATE unknown_samples SET raw_record=?,sha256=? WHERE group_id != ?",
            (control, sha256(control).hexdigest(), path.split("/")[-2]),
        )
    assert client.post(path, json=data).json()["error"]["code"] == "invalid_review"
    path, data, _ = draft(client)
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(
            pool.map(lambda _: client.post(path, json=data).json(), range(3))
        )
    assert sorted(r["replayed"] for r in results) == [False, True, True]
    assert len(client.get(BASE + "/demo/1.0.0").json()["history"]) == 2


@pytest.mark.parametrize("relation", ["selected", "control"])
def test_damaged_evidence_blocks_registration(studio, relation):
    client, db = studio
    path, data, _ = draft(client)
    group_id = path.split("/")[-2]
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute(
            "UPDATE unknown_samples SET raw_record=? WHERE (group_id = ?) = ?",
            (b"private synthetic data", group_id, relation == "selected"),
        )
    before = db.read_bytes()
    response = client.post(path, json=data)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "sample_integrity"
    assert "private synthetic data" not in response.text
    assert client.get(BASE).json()["total"] == 0
    assert db.read_bytes() == before
