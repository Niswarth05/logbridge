"""Exercise independent evidence through the protected Studio approval routes."""

import base64
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256

import pytest

from logbridge.activation import transition
from logbridge.parsers.registry import record_parser
from logbridge.registry_runtime import load_snapshot
from test_activation import _change
from test_registration import BASE, SOURCE, draft, retain, snapshot
from test_registration import studio as studio

RECORD = "SRC=192.0.2.45 DST=198.51.100.8 SPT=50501 DPT=443 PROTO=TCP ACTION=DENY"
EXPECTED = {
    "source_ip": "192.0.2.45",
    "destination_ip": "198.51.100.8",
    "action": "block",
}


def encoded(payload):
    return base64.b64encode(payload).decode("ascii")


def labels(expected=EXPECTED, record=RECORD):
    return json.dumps(
        {
            "schema_version": 1,
            "fields": list(EXPECTED),
            "samples": [{"id": "held-out", "record": record, "expected": expected}],
        }
    ).encode()


def request(client):
    path, data, _ = draft(client)
    body = {
        k: data[k] for k in ("revision", "settings", "mappings", "definition_sha256")
    }
    return path, path.replace("register-parser", "test-parser"), body


def review(client, payload):
    path, test, body = request(client)
    if payload is not None:
        body["expectations_base64"] = encoded(payload)
    response = client.post(test, json=body)
    assert (
        response.status_code == 200 and response.headers["cache-control"] == "no-store"
    )
    result = response.json()
    return path, test, body, result


def approval(body, result):
    return {**body, "approved": True, "review_token": result["review_token"]}


@pytest.mark.parametrize(
    "payload,status,count",
    [
        (None, "unassessed", 0),
        (labels({}), "unassessed", 0),
        (labels({"action": "block"}), "partially_assessed", 1),
        (labels(), "passed", 3),
    ],
)
def test_review_gate_and_minimal_audit(studio, payload, status, count):
    client, db = studio
    before = snapshot(db)
    path, _, body, result = review(client, payload)
    semantic = result["semantic"]
    assert result["passed"] and semantic["status"] == status
    assert semantic["compared"] == count
    assert semantic["total"] == (3 if payload else 0)
    assert semantic["expectation_sha256"] == (
        sha256(payload).hexdigest() if payload else None
    )
    assert semantic["definition_sha256"] == body["definition_sha256"]
    assert RECORD not in json.dumps(result)
    assert "samples" not in result["summary"]["semantic"]
    data = approval(body, result)
    if status != "passed":
        for risk in (False, 1, "true"):
            assert (
                client.post(
                    path, json={**data, "acknowledge_semantic_risk": risk}
                ).status_code
                == 422
            )
        assert (
            client.post(path, json={**data, "acknowledge_warnings": True}).json()[
                "error"
            ]["code"]
            == "semantic_risk_required"
        )
        data["acknowledge_semantic_risk"] = True
    saved = client.post(path, json=data)
    assert saved.status_code == 200, saved.text
    assert client.post(path, json=data).json()["replayed"]
    info = client.get(BASE + "/demo/1.0.0").json()
    assert info["test_summary"]["semantic"] == {
        **result["summary"]["semantic"],
        "risk_acknowledged": status != "passed",
    }
    assert info["definition_sha256"] == semantic["definition_sha256"]
    assert snapshot(db) == before
    for secret in (
        b"held-out",
        b"192.0.2.45",
        b"198.51.100.8",
        encoded(labels()).encode(),
    ):
        assert secret not in db.read_bytes() and secret not in saved.content


@pytest.mark.parametrize(
    "payload,errors",
    [
        (labels({"source_ip": "198.51.100.8"}), 0),
        (labels({"source_ip": None}), 0),
        (labels(record="NOT A MATCH"), 1),
    ],
)
def test_failed_review_revokes_receipts_and_cannot_be_downgraded(
    studio, payload, errors
):
    client, db = studio
    before = db.read_bytes()
    path, test, body, passed = review(client, labels())
    bad = {**body, "expectations_base64": encoded(payload)}
    failed = client.post(test, json=bad).json()
    assert failed["passed"] and "review_token" not in failed
    assert failed["semantic"]["status"] == "failed"
    assert failed["semantic"]["parse_errors"] == errors
    assert failed["semantic"]["mismatches"] == 1 - errors
    assert "review_token" not in client.post(test, json=bad).json()
    for attempt, code in [(body, "invalid_review"), (bad, "semantic_failed")]:
        data = approval(attempt, passed)
        data["acknowledge_semantic_risk"] = True
        assert client.post(path, json=data).json()["error"]["code"] == code
    for downgrade in (None, encoded(labels({})), encoded(labels({"action": "block"}))):
        r = client.post(test, json={**body, "expectations_base64": downgrade})
        assert (
            r.status_code == 409
            and r.json()["error"]["code"] == "expectations_required"
        )
    assert db.read_bytes() == before
    updated = client.post(test, json=body).json()
    assert client.post(path, json=approval(body, updated)).status_code == 200


def test_changed_label_bytes_and_stale_evidence(studio):
    client, db = studio
    path, test, body, result = review(client, labels())
    data = approval(body, result)
    changed = encoded(labels() + b"\n")
    for edit in (
        {"expectations_base64": changed},
        {"expectations_base64": None},
        {"definition_sha256": "a" * 64},
    ):
        assert (
            client.post(
                path, json={**data, **edit, "acknowledge_semantic_risk": True}
            ).status_code
            == 409
        )
    new = {**body, "expectations_base64": changed}
    current = client.post(test, json=new).json()
    assert (
        current["semantic"]["expectation_sha256"]
        != result["semantic"]["expectation_sha256"]
    )
    assert client.post(path, json=data).status_code == 409
    retain(db)
    assert (
        client.post(path, json=approval(new, current)).json()["error"]["code"]
        == "samples_changed"
    )


def test_approval_recomputes_semantics(studio, monkeypatch):
    from logbridge import registration

    client, db = studio
    path, _, body, result = review(client, labels())
    before = db.read_bytes()
    original = registration.validate_samples

    def changed(parse, expected):
        return {**original(parse, expected), "status": "failed", "mismatches": 1}

    monkeypatch.setattr(registration, "validate_samples", changed)
    assert (
        client.post(path, json=approval(body, result)).json()["error"]["code"]
        == "semantic_failed"
    )
    assert db.read_bytes() == before


def test_api_protection_and_size_limits(studio):
    client, db = studio
    before = db.read_bytes()
    path, test, body, result = review(client, labels())
    for url, request_body in ((test, body), (path, approval(body, result))):
        for headers, status in (
            ({"Host": "other.invalid"}, 400),
            ({"Origin": "http://other.invalid"}, 403),
            ({"X-LogBridge-CSRF": "invalid"}, 403),
        ):
            assert (
                client.post(url, json=request_body, headers=headers).status_code
                == status
            )
        for key in (
            "semantic",
            "expectation_sha256",
            "status",
            "summary",
            "risk_acknowledged",
        ):
            assert (
                client.post(url, json={**request_body, key: "passed"}).status_code
                == 422
            )
        for content in ("%%%", "", encoded(b"\xff"), encoded(b'{"x":"private","x":2}')):
            r = client.post(url, json={**request_body, "expectations_base64": content})
            assert r.status_code == 422 and "private" not in r.text
        too_large = encoded(b"x" * (256 * 1024 + 1))
        assert (
            client.post(
                url, json={**request_body, "expectations_base64": too_large}
            ).status_code
            == 413
        )
    padded = labels().ljust(256 * 1024)
    tested = client.post(test, json={**body, "expectations_base64": encoded(padded)})
    assert tested.json()["semantic"]["expectation_sha256"] == sha256(padded).hexdigest()
    assert db.read_bytes() == before


def test_legacy_summary_remains_usable_without_semantic_metadata(studio):
    client, db = studio
    path, _, body, result = review(client, None)
    data = {**approval(body, result), "acknowledge_semantic_risk": True}
    assert client.post(path, json=data).status_code == 200
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute(
            "UPDATE registered_parsers SET test_summary=json_remove(test_summary,'$.semantic')"
        )
    historical = client.get(BASE + "/demo/1.0.0").json()
    assert "semantic" not in historical["test_summary"]
    transition(db, _change(db))
    event = record_parser("auto", load_snapshot(db).parsers)(
        SOURCE.read_text().splitlines()[0]
    )
    assert event.parser_id == "demo" and event.action == "block"
    assert event.definition_sha256 == historical["definition_sha256"]
    assert (
        client.get(BASE + "/demo/1.0.0").json()["test_summary"]
        == historical["test_summary"]
    )


def test_failed_final_assessment_requires_passing_retest(studio):
    client, db = studio
    before = db.read_bytes()
    path, test, body, result = review(client, None)
    data = {**approval(body, result), "acknowledge_semantic_risk": True}
    wrong = encoded(labels({"action": "allow"}))
    rejected = client.post(path, json={**data, "expectations_base64": wrong})
    assert rejected.json()["error"]["code"] == "semantic_failed"
    assert client.post(path, json=data).status_code == 409
    assert (
        client.post(test, json=body).json()["error"]["code"] == "expectations_required"
    )
    assert db.read_bytes() == before
    fixed = {**body, "expectations_base64": encoded(labels())}
    current = client.post(test, json=fixed).json()
    # An obsolete token cannot revoke the current passing assessment.
    assert (
        client.post(path, json={**data, "expectations_base64": wrong}).status_code
        == 409
    )
    assert client.post(path, json=approval(fixed, current)).status_code == 200


def test_concurrent_semantic_approval_and_expiry(studio, monkeypatch):
    from logbridge import registration

    client, db = studio
    path, test, body, result = review(client, labels())
    old = approval(body, result)
    issued = int(old["review_token"].partition(".")[0])
    with monkeypatch.context() as scoped:
        scoped.setattr(registration.time, "time", lambda: issued + 901)
        assert client.post(path, json=old).json()["error"]["code"] == "invalid_review"
    current = approval(body, client.post(test, json=body).json())
    with ThreadPoolExecutor(max_workers=3) as pool:
        responses = list(
            pool.map(lambda data: client.post(path, json=data), [old, current, current])
        )
    assert responses[0].status_code == 409
    assert sorted(r.json()["replayed"] for r in responses[1:]) == [False, True]
    assert len(client.get(BASE + "/demo/1.0.0").json()["history"]) == 2


def test_indistinguishable_addresses_require_review_and_preserve_audit(studio):
    client, db = studio
    before = snapshot(db)
    payload = labels(
        {**EXPECTED, "destination_ip": "192.0.2.45"},
        RECORD.replace("198.51.100.8", "192.0.2.45"),
    )
    path, _, body, result = review(client, payload)
    semantic = result["semantic"]
    assert semantic["status"] == "partially_assessed"
    assert semantic["compared"] == semantic["total"] == 3
    assert semantic["samples"][0]["fields"]["action"]["status"] == "passed"
    warnings = semantic["direction_warnings"]
    assert warnings[0]["fields"] == ["source_ip", "destination_ip"]
    data = approval(body, result)
    assert (
        client.post(path, json=data).json()["error"]["code"] == "semantic_risk_required"
    )
    assert (
        client.post(path, json={**data, "acknowledge_semantic_risk": True}).status_code
        == 200
    )
    saved = client.get(BASE + "/demo/1.0.0").json()["test_summary"]["semantic"]
    assert saved["risk_acknowledged"] and saved["direction_warnings"] == warnings
    assert "192.0.2.45" not in json.dumps(saved)
    assert snapshot(db) == before
