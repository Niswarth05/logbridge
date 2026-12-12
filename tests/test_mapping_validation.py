"""Compatibility checks use actual retained evidence, never a browser report."""

import json
from importlib import import_module
from pathlib import Path

import pytest

from logbridge.cli import main
from logbridge.mapping_validation import Assignment, validate_mappings

BASE = "/api/v1/unknown/groups"
ORIGIN = "http://127.0.0.1"
SAMPLES = Path(__file__).resolve().parents[1] / "datasets/samples"
FIXTURE = SAMPLES / "advanced-discovery.txt"


def check_column(values, target):
    page = {
        "group": {
            "fingerprint_version": 1,
            "group_id": "synthetic",
            "occurrences": len(values),
        },
        "total": len(values),
        "revision": "a" * 64,
        "samples": [{"raw_record": f"peer={v}"} for v in values],
    }
    return validate_mappings(page, [Assignment(0, "peer", target)])


@pytest.mark.parametrize(
    ("target", "values", "error"),
    [
        ("source_ip", ["a", "b"], "incompatible_type"),
        ("destination_ip", ["192.0.2.1", "not-an-ip"], "incompatible_type"),
        ("source_port", ["65535", "65536"], "invalid_port"),
        ("destination_port", ["-1", "0"], "invalid_port"),
        ("http_status", ["099", "200"], "invalid_http_status"),
        ("http_status", ["599", "600"], "invalid_http_status"),
        ("network_protocol", ["UDP", "unknown"], "unsupported_protocol"),
        ("action", ["ALLOW", "SUCCESS"], "unsupported_action"),
        ("outcome", ["FAILED", "DENY"], "unsupported_outcome"),
        (
            "original_timestamp",
            ["2026-02-29T11:00:00Z", "2026-02-28T11:00:00Z"],
            "invalid_timestamp",
        ),
        ("original_timestamp", ["1234", "5678"], "invalid_timestamp"),
        ("source_ip", ["192.0.2.1"] * 2, "insufficient_evidence"),
    ],
)
def test_incompatible(target, values, error):
    result = check_column(values, target)
    assert not result["valid"]
    assert result["fields"][0]["errors"][0]["code"] == error
    assert result["errors"][-1]["position"] == 0


@pytest.mark.parametrize(
    ("target", "values"),
    [
        ("source_ip", ["192.0.2.1", "2001:db8::2"]),
        ("destination_port", ["0", "65535"]),
        ("network_protocol", ["ICMPv6", "tcp"]),
        ("http_status", ["100", "599"]),
    ],
)
def test_compatible_ambiguous_roles(target, values):
    result = check_column(values, target)
    assert result["valid"] and not result["warnings"]
    assert result["fields"][0]["decision"] == "manual"


def test_unknown_offset_warning():
    result = check_column(
        ["2026-12-12T11:00:00-00:00", "2026-12-12T11:00:01Z"], "original_timestamp"
    )
    assert result["valid"] and result["warnings"][0]["code"] == "unknown_local_offset"


def retain(db, source, *args):
    assert (
        main(
            [
                "parse",
                str(source),
                "--db",
                str(db),
                "--retain-unknown",
                "--parser",
                "auto",
                *args,
            ]
        )
        == 1
    )


@pytest.fixture
def db(tmp_path, capsys):
    db = tmp_path / "studio.db"
    assert (
        main(
            ["parse", str(SAMPLES / "nginx.log"), "--parser", "nginx", "--db", str(db)]
        )
        == 0
    )
    retain(db, FIXTURE)
    assert capsys.readouterr().err.count("unrecognized format") == 11
    return db


@pytest.fixture
def client(db):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    app = import_module("logbridge.api").create_app(db)
    with import_module("fastapi.testclient").TestClient(
        app, base_url=ORIGIN
    ) as browser:
        token = browser.get("/api/v1/imports/csrf").json()["token"]
        browser.headers.update({"Origin": ORIGIN, "X-LogBridge-CSRF": token})
        yield browser


def draft(client, key="SPT"):
    groups = client.get(BASE).json()["groups"]
    group = next(
        g
        for g in groups
        if (not g["key_preview"] if key is None else key in g["key_preview"])
    )
    path = BASE + "/" + group["group_id"]
    report = client.get(path + "/suggestions").json()
    assert len(set(report["targets"])) == 9
    fields = sorted(
        report["suggested"] + report["unresolved"], key=lambda item: item["position"]
    )
    return path + "/validate-mappings", {
        "revision": report["revision"],
        "mappings": [
            {"position": f["position"], "key": f.get("key"), "target": f.get("target")}
            for f in fields
        ],
    }


def post(client, path, body, status=200):
    response = client.post(path, json=body)
    assert response.status_code == status, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    assert "access-control-allow-origin" not in response.headers
    assert not any(
        value in response.text
        for value in ("192.0.2.", "raw_record", "advanced-discovery", "forged")
    )
    return response.json()


def test_review_all_groups_without_writes(client, db):
    before = db.read_bytes()
    for key in ("SPT", "HTTP_STATUS", "AUTH_RESULT"):
        path, body = draft(client, key)
        result = post(client, path, body)
        assert result["valid"] and result["revision"] == body["revision"]
        assert {row["decision"] for row in result["fields"]} == {"accepted"}
        assert [w["code"] for w in result["warnings"]] == (
            ["missing_timezone"] if key == "AUTH_RESULT" else []
        )
    path, body = draft(client, "PORT")
    assert post(client, path, body)["errors"][0]["code"] == "empty_mapping"
    choices = body["mappings"]
    choices[0]["target"] = "source_port"
    choices[1]["target"] = "http_status"
    choices[2]["target"] = "network_protocol"
    result = post(client, path, body)
    assert not result["valid"] and result["errors"][0]["code"] == "unsupported_protocol"
    choices[2]["target"] = None
    result = post(client, path, body)
    assert result["valid"]
    assert [r["decision"] for r in result["fields"]] == ["manual", "manual", "unmapped"]
    assert db.read_bytes() == before


def test_conflict_and_override(client, db):
    before = db.read_bytes()
    path, body = draft(client)
    rows = body["mappings"]
    rows[1]["target"] = "source_ip"
    result = post(client, path, body)
    assert not result["valid"]
    assert [(e["position"], e["code"]) for e in result["errors"]] == [
        (0, "duplicate_target"),
        (1, "duplicate_target"),
    ]
    rows[0]["target"] = "destination_ip"
    body["mappings"].reverse()
    result = post(client, path, body)
    assert result["valid"] and all(
        r["decision"] == "overridden" for r in result["fields"][:2]
    )
    assert db.read_bytes() == before


def test_positional_draft(client, db):
    source = db.parent / "synthetic.txt"
    source.write_text("192.0.2.1|443\n2001:db8::1|80\n")
    retain(db, source)
    path, body = draft(client, None)
    assert all(m["key"] is None for m in body["mappings"])
    body["mappings"][0]["target"] = "destination_ip"
    assert post(client, path, body)["valid"]
    body["mappings"][0]["key"] = "peer"
    post(client, path, body, 422)


def test_snapshot_changed_even_at_same_count(client, db):
    path, body = draft(client)
    retain(db, FIXTURE, "--unknown-samples-per-group", "3")
    before = db.read_bytes()
    assert post(client, path, body, 409)["error"]["code"] == "samples_changed"
    assert post(client, *draft(client))["valid"]
    post(client, BASE + "/absent/validate-mappings", body, 404)
    assert db.read_bytes() == before


def test_untrusted_drafts(client, db):
    before = db.read_bytes()
    path, body = draft(client)
    rows = body["mappings"]
    for changes in (
        {"key": "forged"},
        {"position": False},
        {"position": 1},
        {"position": 64},
        {"target": "raw_log"},
        {"target": True},
        {"evidence": {"forged": 1}},
        {"decision": "accepted"},
    ):
        post(
            client, path, {**body, "mappings": [{**rows[0], **changes}, *rows[1:]]}, 422
        )
    for invalid in (
        {"mappings": rows},
        {**body, "revision": None},
        {**body, "mappings": rows[:-1]},
        {**body, "valid": True},
        {**body, "mappings": rows * 11},
    ):
        post(client, path, invalid, 422)
    post(client, path + "?db=forged", body, 422)
    headers = {"Content-Type": "application/json"}
    for data in (
        b"\xff",
        b"{",
        b"[" * 1500,
        ('{"revision":"forged",' + json.dumps(body)[1:]).encode(),
    ):
        assert client.post(path, content=data, headers=headers).status_code == 422
    assert client.post(path, content=b"x" * 16385, headers=headers).status_code == 413
    assert (
        client.post(path, content=iter([b"x" * 9000] * 2), headers=headers).status_code
        == 413
    )
    assert db.read_bytes() == before


def test_request_protections(client, db):
    path, body = draft(client)
    before = db.read_bytes()
    for name, value, status in (
        ("Host", "untrusted.invalid", 400),
        ("Origin", "https://example.invalid", 403),
        ("Sec-Fetch-Site", "cross-site", 403),
        ("X-LogBridge-CSRF", "forged", 403),
        ("Content-Type", "text/plain", 415),
        ("Content-Encoding", "gzip", 415),
    ):
        assert client.post(path, json=body, headers={name: value}).status_code == status
    del client.headers["X-LogBridge-CSRF"]
    post(client, path, body, 403)
    assert db.read_bytes() == before


def test_lower_configured_limit_is_respected(db, client):
    path, body = draft(client)
    app = import_module("logbridge.api").create_app(db, upload_limit=80)
    with import_module("fastapi.testclient").TestClient(
        app, base_url=ORIGIN
    ) as limited:
        token = limited.get("/api/v1/imports/csrf").json()["token"]
        limited.headers.update({"Origin": ORIGIN, "X-LogBridge-CSRF": token})
        post(limited, path, body, 413)


def test_full_width_draft(client, db):
    source = db.parent / "wide.txt"
    keys = [f"field{i:059d}" for i in range(64)]
    source.write_text(
        "".join(" ".join(f"{key}={n}" for key in keys) + "\n" for n in (0, 1))
    )
    retain(db, source)
    path, body = draft(client, keys[0])
    assert len(body["mappings"]) == 64
    body["mappings"][-1]["target"] = "source_port"
    assert post(client, path, body)["valid"]
