"""Synthetic end-to-end activation, protected requests and live registry changes."""

import io
import json
import socket
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from uuid import uuid4

import pytest

from logbridge.activation import prepare_change, transition
from logbridge.cli import main
from logbridge.registry_runtime import load_snapshot
from logbridge.registry_state import RegistryError, history
from logbridge.registry_storage import export_registered
from logbridge.storage import verify_event
from test_collection_api import _await, _listener
from test_registration import BASE, SOURCE, register
from test_registration import studio as studio

LINE = SOURCE.read_bytes().splitlines()[0]
V1 = "1.0.0"
V2 = "1.1.0"


def _change(db, action="activate", version=V1, name="demo"):
    return replace(
        prepare_change(db, name, action, version, None, uuid4().hex), confirmed=True
    )


def _body(change):
    return {
        key: getattr(change, key)
        for key in (
            "version",
            "definition_sha256",
            "expected_revision",
            "request_id",
            "confirmed",
        )
    }


def _events(db):
    with closing(sqlite3.connect(db)) as conn:
        return [
            json.loads(row[0])
            for row in conn.execute("SELECT event_json FROM events ORDER BY rowid")
            if json.loads(row[0])["parser_id"] == "demo"
        ]


def _preview(client, parser="auto"):
    return client.post(
        "/api/v1/imports/preview",
        params={"parser": parser},
        content=LINE,
        headers={
            "Content-Type": "application/octet-stream",
            "X-LogBridge-Filename": "synthetic.log",
        },
    )


def test_end_to_end_cli_browser_and_recovery(studio, tmp_path, capsys):
    client, db = studio
    path = tmp_path / "sample.txt"
    path.write_bytes(LINE + b"\n")
    assert register(client).status_code == 200
    args = ["--db", str(db)]

    def parse(parser="auto", *flags):
        return main(["parse", str(path), "--parser", parser, *args, *flags])

    def run(action, *params):
        return main(["registry", action, "demo", *params, *args, "--yes"])

    assert parse() == 1
    assert _preview(client, "demo").status_code == 422
    assert run("activate", V1, "--expected-revision", "0", "--request-id", "first") == 0
    assert parse() == parse("demo") == 0
    assert _preview(client).json()["successful"] == 1
    preview = _preview(client, "demo").json()
    assert (
        client.post(
            "/api/v1/imports/" + preview["import_id"] + "/commit", json={}
        ).status_code
        == 200
    )
    assert _events(db)[-1] == preview["events"][0]["event"]
    # Using the first version must not reserve this ID against its own next version.
    assert register(client, V2, event_type="updated").status_code == 200
    stale = _preview(client).json()
    assert run("activate", V2) == 0
    assert (
        client.post(
            "/api/v1/imports/" + stale["import_id"] + "/commit", json={}
        ).status_code
        == 409
    )
    assert parse() == 0
    assert run("rollback") == 0
    assert parse() == 0
    assert run("deactivate") == 0
    assert parse("auto", "--retain-unknown") == 1
    assert run("activate", V1, "--expected-revision", "0", "--request-id", "first") == 0
    assert not client.get(BASE + "/active").json()["parsers"]
    assert parse() == 1
    with closing(sqlite3.connect(db)) as conn:
        assert conn.execute("SELECT count(*) FROM unknown_samples").fetchone()[0] == 12
    events = _events(db)
    assert [e["event_type"] for e in events] == ["example"] * 3 + ["updated", "example"]
    assert [e["registry_revision"] for e in events] == [1, 1, 1, 2, 3]
    for e in events:
        item = client.get(BASE + "/demo/" + e["parser_version"]).json()
        assert e["definition_sha256"] == item["definition_sha256"]
        assert verify_event(db, e["event_id"]) == "verified"
    capsys.readouterr()
    assert main(["registry", "history", "demo", *args]) == 0
    log = json.loads(capsys.readouterr().out)
    assert [entry["action"] for entry in log["history"]] == [
        "deactivate",
        "rollback",
        "switch",
        "activate",
    ]
    assert (
        client.get(BASE + "/demo/history?limit=1&offset=1").json()["history"]
        == log["history"][1:2]
    )
    assert all(row["occurred_at"].endswith("+00:00") for row in log["history"])
    assert history(db, "demo")["current"] is None


def test_confirmation_security_and_atomic_retries(studio, monkeypatch):
    client, db = studio
    assert register(client).status_code == 200
    assert register(client, V2).status_code == 200
    path = BASE + "/demo/activate"
    first = _change(db)
    data = _body(first)
    monkeypatch.setattr("sys.stdin", io.StringIO("no\n"))
    assert main(["registry", "activate", "demo", V1, "--db", str(db)]) == 1
    for key, value, status in [
        ("Origin", "https://external.invalid", 403),
        ("Host", "external.invalid", 400),
        ("X-LogBridge-CSRF", "wrong", 403),
        ("Sec-Fetch-Site", "cross-site", 403),
    ]:
        assert client.post(path, json=data, headers={key: value}).status_code == status
    for extra in [
        {"confirmed": False},
        {"confirmed": 1},
        {"active": True},
        {"expected_revision": -1},
    ]:
        assert client.post(path, json={**data, **extra}).status_code == 422
    assert (
        client.post(path, json={**data, "definition_sha256": "f" * 64}).status_code
        == 409
    )
    assert (
        client.post(
            path, content=b"x" * 4097, headers={"Content-Type": "application/json"}
        ).status_code
        == 413
    )
    assert client.post(BASE + "/ssh/activate", json=data).status_code == 409
    assert client.post(BASE + "/absent/activate", json=data).status_code == 404
    assert client.get(BASE + "/demo/history").json()["total"] == 0

    second = _change(db, version=V2)
    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [
            pool.submit(client.post, path, json=_body(c)) for c in [first, second]
        ]
        results = [r.result() for r in requests]
    assert sorted(r.status_code for r in results) == [200, 409]
    winner = next(
        c for c, r in zip([first, second], results, strict=True) if r.status_code == 200
    )
    loser = second if winner == first else first
    assert client.post(path, json=_body(winner)).json()["replayed"]
    assert (
        client.post(path, json=_body(loser)).json()["error"]["code"] == "stale_registry"
    )
    assert (
        client.post(
            path, json=_body(replace(loser, request_id=winner.request_id))
        ).json()["error"]["code"]
        == "request_conflict"
    )
    assert history(db, "demo")["total"] == 1


def test_transaction_failure_tampering_and_directory_collisions(
    studio, tmp_path, capsys
):
    client, db = studio
    assert register(client).status_code == 200
    assert register(client, V2).status_code == 200
    transition(db, _change(db))
    switch = _change(db, version=V2)
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("""CREATE TRIGGER abort_transition AFTER INSERT ON parser_transitions
           BEGIN SELECT RAISE(ABORT,'synthetic failure'); END""")
        assert (
            client.post(BASE + "/demo/activate", json=_body(switch)).status_code == 503
        )
        assert history(db, "demo")["current"]["version"] == V1
        assert history(db, "demo")["total"] == 1
        conn.execute("DROP TRIGGER abort_transition")
        with conn:
            conn.execute(
                "UPDATE registered_parsers SET definition=? WHERE version=?",
                (b"{}", V2),
            )
        with pytest.raises(RegistryError, match="evidence changed"):
            transition(db, switch)
        assert history(db, "demo")["total"] == 1
    root = tmp_path / "local"
    root.mkdir()
    definition = root / "example.json"
    definition.write_bytes(export_registered(db, "demo", V1))
    args = [
        "parse",
        str(SOURCE),
        "--db",
        str(db),
        "--parser",
        "auto",
        "--parser-dir",
        str(root),
    ]
    assert main(args) == 1
    assert "Duplicate file" in capsys.readouterr().err
    data = json.loads(definition.read_bytes())
    definition.write_text(json.dumps({**data, "parser_id": "another"}))
    assert main(args) == 1
    assert "ambiguous format: another, demo" in capsys.readouterr().err
    assert not _events(db)


def test_activation_rechecks_approved_collision(studio):
    client, db = studio
    assert register(client).status_code == 200
    transition(db, _change(db))
    # Simulate a previously approved archive with a second copy of the same rule.
    from hashlib import sha256

    raw = export_registered(db, "demo", V1).replace(b'"demo"', b'"alternate"')
    digest = sha256(raw).hexdigest()
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute(
            """INSERT INTO registered_parsers SELECT 'alternate',version,name,schema_version,
                ?,?,registered_at,origin,group_id,revision,test_summary,prefix FROM registered_parsers WHERE parser_id='demo'""",
            (raw, digest),
        )
        conn.execute("""INSERT INTO parser_approvals SELECT 'alternate',version,approved_at,approval_status,
                 warnings_acknowledged,notes,'alternate' FROM parser_approvals WHERE parser_id='demo'""")
        conn.execute(
            """INSERT INTO parser_audit SELECT NULL,occurred_at,action,'alternate',version,?,result,origin
                   FROM parser_audit WHERE parser_id='demo'""",
            (digest,),
        )
    with pytest.raises(RegistryError, match="conflicts"):
        transition(db, _change(db, name="alternate"))
    assert load_snapshot(db).revision == 1


def test_two_live_collectors_and_failed_reload(studio, monkeypatch):
    client, db = studio
    monkeypatch.setattr("logbridge.collection_monitor.HEARTBEAT_SECONDS", 0.12)
    assert register(client).status_code == 200
    assert register(client, V2, event_type="updated").status_code == 200

    def sessions():
        return client.get("/api/v1/collections/sessions").json()["sessions"]

    def synced(rev):
        _await(
            lambda: all(
                s["registry_revision"] == rev and not s["registry_error"]
                for s in sessions()
            )
        )

    with (
        _listener(db, "udp") as (udp, _, u),
        _listener(db, "tcp") as (tcp, _, t),
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
        socket.create_connection(tcp, timeout=5) as stream,
    ):

        def send():
            sender.sendto(LINE, udp)
            stream.sendall(LINE + b"\n")

        synced(0)
        send()
        _await(lambda: all(s["rejected"] == 1 for s in sessions()))
        for rev, change in [
            (1, ("activate", V1)),
            (2, ("activate", V2)),
            (3, ("rollback", V1)),
        ]:
            transition(db, _change(db, *change))
            synced(rev)
            send()
            _await(lambda rev=rev: len(_events(db)) == rev * 2)
        original = export_registered(db, "demo", V1)
        with closing(sqlite3.connect(db)) as conn:
            with conn:
                conn.execute(
                    "UPDATE registered_parsers SET definition=? WHERE version=?",
                    (b"{}", V1),
                )
            _await(
                lambda: all(
                    s["registry_error"] == "integrity_mismatch" for s in sessions()
                )
            )
            send()
            _await(lambda: all(s["rejected"] == 2 for s in sessions()))
            with conn:
                conn.execute(
                    "UPDATE registered_parsers SET definition=? WHERE version=?",
                    (original, V1),
                )
        synced(3)
        send()
        _await(lambda: len(_events(db)) == 8)
        transition(db, _change(db, "deactivate"))
        synced(4)
        send()
        _await(lambda: all(s["rejected"] == 3 for s in sessions()))
    for result in (u, t):
        stats = result.result()
        assert (stats.received, stats.accepted, stats.rejected, stats.dropped) == (
            7,
            4,
            3,
            0,
        )
    assert [row["parser_version"] for row in _events(db)] == [
        V1,
        V1,
        V2,
        V2,
        V1,
        V1,
        V1,
        V1,
    ]
    for row in _events(db):
        assert verify_event(db, row["event_id"]) == "verified"


def test_fresh_collision_checks_and_evicted_source(studio, tmp_path):
    client, db = studio
    assert register(client).status_code == 200
    change = _change(db)
    other = tmp_path / "other.log"
    other.write_bytes(LINE + b" EXTRA=unrelated\n")
    assert (
        main(
            [
                "parse",
                str(other),
                "--db",
                str(db),
                "--parser",
                "auto",
                "--retain-unknown",
            ]
        )
        == 1
    )
    with pytest.raises(RegistryError, match="another retained group"):
        transition(db, change)
    assert history(db, "demo")["total"] == 0
    # Simulate retention eviction. The approved bytes outlive the samples.
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("DELETE FROM unknown_samples")
        conn.execute("DELETE FROM unknown_groups")
    assert transition(db, change)["revision"] == 1


def test_tampered_active_definition_blocks_import_and_can_be_disabled(studio):
    client, db = studio
    assert register(client).status_code == 200
    transition(db, _change(db))
    preview = _preview(client).json()
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("UPDATE registered_parsers SET definition=?", (b"{}",))
    assert (
        client.post(
            "/api/v1/imports/" + preview["import_id"] + "/commit", json={}
        ).status_code
        == 409
    )
    assert _preview(client).status_code == 409 and not _events(db)
    assert transition(db, _change(db, "deactivate"))["target_version"] is None
    assert _preview(client).json()["rejected"] == 1


def test_invalid_event_provenance():
    from logbridge.parsers.registry import record_parser

    event = record_parser("ufw")(
        "[UFW BLOCK] SRC=192.0.2.4 DST=198.51.100.1 PROTO=UDP SPT=5000 DPT=53"
    )
    for invalid in (
        {"definition_sha256": "a" * 64},
        {"registry_revision": 1},
        {"registry_revision": 0, "definition_sha256": "a" * 64},
        {"registry_revision": 1, "definition_sha256": "G" * 64},
    ):
        with pytest.raises(ValueError, match="provenance"):
            replace(event, **invalid)


def test_explicit_collector_suspends_until_reactivated(studio, monkeypatch, tmp_path):
    from test_collector import _running_collector, _send

    client, db = studio
    missing = tmp_path / "missing.sqlite3"
    with pytest.raises(SystemExit) as exc:
        main(["collect", "--parser", "demo", "--port", "0", "--db", str(missing)])
    assert exc.value.code == 2 and not missing.exists()
    monkeypatch.setattr("logbridge.collection_monitor.HEARTBEAT_SECONDS", 0.12)
    assert register(client).status_code == 200
    transition(db, _change(db))

    def session():
        return client.get("/api/v1/collections/sessions").json()["sessions"][0]

    with _running_collector(db, parser_name="demo") as (address, _, result):
        _send(address, LINE)
        _await(lambda: len(_events(db)) == 1)
        transition(db, _change(db, "deactivate"))
        _await(lambda: session()["registry_error"] == "inactive_parser")
        _send(address, LINE)
        _await(lambda: session()["rejected"] == 1)
        transition(db, _change(db))
        _await(lambda: session()["registry_revision"] == 3)
        _send(address, LINE)
        _await(lambda: len(_events(db)) == 2)
    assert result.result().accepted == 2
    assert [e["registry_revision"] for e in _events(db)] == [1, 3]
