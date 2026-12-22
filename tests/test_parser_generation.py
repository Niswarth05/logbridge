"""Offline generation and validation of temporary, explicitly reviewed definitions."""

import json
from dataclasses import replace
from hashlib import sha256
from importlib import import_module
from pathlib import Path

import pytest

from logbridge.cli import main
from logbridge.expectations import load_expectations
from logbridge.mapping_validation import Assignment
from logbridge.parser_generation import GenerationError, ParserSettings, generate_parser
from logbridge.parser_testing import run_parser_tests
from logbridge.parsers import ParseError
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.definition import DefinitionError, parse_definition
from logbridge.parsers.registry import PARSERS
from logbridge.semantic_validation import validate_samples
from logbridge.storage import verify_event
from logbridge.unknown_queries import suggestions

ROOT = Path(__file__).resolve().parents[1] / "datasets/samples"
SOURCE = ROOT / "advanced-discovery.txt"
BASE = "/api/v1/unknown/groups"
SETTINGS = ParserSettings(
    "lab-test",
    "Lab test",
    "1.0.0",
    "network",
    "connection",
    "lab",
    "SYN-FW|",
    (),
    True,
    True,
)


def page_for(*records):
    return {
        "group": {
            "group_id": "example",
            "fingerprint_version": 1,
            "occurrences": len(records),
        },
        "revision": "a" * 64,
        "total": len(records),
        "samples": [{"raw_record": r} for r in records],
    }


def positional():
    return page_for(
        "SYN-FW|DeNy|192.0.2.1|secret\r\n", "SYN-FW|PERMIT|2001:db8::1|private\n"
    )


def build(page, targets, settings=SETTINGS, **kwargs):
    return generate_parser(
        page,
        "example",
        page["revision"],
        [Assignment(i, None, t) for i, t in enumerate(targets)],
        settings,
        **kwargs,
    )


def test_delimited_exact_round_trip():
    page = positional()
    targets = [None, "action", "source_ip", None]
    assert "SYN-FW" not in json.dumps(suggestions(page))
    draft = build(page, targets)
    assert draft.payload == build(page, targets).payload
    with pytest.raises(GenerationError, match="changed"):
        run_parser_tests(draft, {**page, "revision": "b" * 64}, [])
    assert parse_definition(draft.payload) == draft.definition
    assert b"secret" not in draft.payload and b"192.0.2." not in draft.payload
    report = run_parser_tests(draft, page, [], preview_index=0)
    assert report["passed"] and report["unmapped_fields"] == 4
    event = report["preview"]
    assert event["action"] == "block" and event["source_ip"] == "192.0.2.1"
    assert event["raw_log"] == page["samples"][0]["raw_record"]
    assert event["unmapped_fields"]["field_3"] == ["secret"]
    second = DeclarativeParser(draft.definition).parse(page["samples"][1]["raw_record"])
    assert second.action == "allow" and str(second.source_ip) == "2001:db8::1"


@pytest.mark.parametrize(
    "tag",
    [
        "admin",
        "192.0.2.4",
        "secret-123",
        "2026-11-30T11:00:00Z",
        "1234",
        "DENY",
        "alice",
        "ALICE",
    ],
)
def test_unusable_positional_prefix(tag):
    page = page_for(tag + "|80", tag + "|90")
    with pytest.raises(GenerationError):
        build(page, [None, "source_port"], replace(SETTINGS, prefix=tag + "|"))


def test_detection_and_transform_limitations():
    with pytest.raises(GenerationError, match="split"):
        build(
            page_for('SYN-FW|80|"a|b"', 'SYN-FW|81|"a|b"'), [None, "source_port", None]
        )
    with pytest.raises(GenerationError, match="ISO"):
        build(
            page_for(
                "SYN-FW|[05/Dec/2026:16:04:56 +0530]",
                "SYN-FW|[05/Dec/2026:16:04:57 +0530]",
            ),
            [None, "original_timestamp"],
        )
    with pytest.raises(GenerationError, match="distinct"):
        build(page_for("SYN-FW|80", "SYN-FW|80"), [None, "source_port"])
    with pytest.raises(GenerationError, match="unused"):
        build(positional(), [None, "action", None, None], registry={"lab-test": object})
    with pytest.raises(DefinitionError, match="65536"):
        parse_definition(b" " * 65537)


def test_overlaps_misses_and_failures(monkeypatch):
    page = positional()
    draft = build(page, [None, "action", "source_ip", None])

    class Other:
        parser_id = "existing"

        def detect(self, raw):
            return raw.startswith("SYN-FW|")

    result = run_parser_tests(
        draft, page, ["SYN-FW|unrelated"] * 40, registry={"existing": Other}
    )
    assert result["parser_collisions"] == ["existing"]
    assert result["potential_false_positives"] == result["other_groups_checked"] == 32
    assert not result["passed"]
    original = DeclarativeParser.parse

    def fail(self, raw):
        if "DeNy" in raw:
            raise ParseError("Synthetic rejection.")
        return replace(original(self, raw), action="block")

    monkeypatch.setattr(DeclarativeParser, "parse", fail)
    report = run_parser_tests(draft, page, [])
    assert report["parse_failures"] == report["field_mismatches"] == 1
    assert report["samples"][1]["mismatches"] == ["action"] and not report["passed"]
    monkeypatch.setattr(DeclarativeParser, "detect", lambda self, raw: False)
    assert run_parser_tests(draft, page, [])["detection_misses"] == 2


def retain(db, source=SOURCE):
    assert (
        main(
            [
                "parse",
                str(source),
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
    db = tmp_path / "synthetic.db"
    assert (
        main(
            [
                "parse",
                str(ROOT / "declarative/firewall.txt"),
                "--parser",
                "lab-firewall",
                "--parser-dir",
                str(ROOT / "declarative/definitions"),
                "--db",
                str(db),
            ]
        )
        == 0
    )
    event = json.loads(capsys.readouterr().out)
    retain(db)
    before = db.read_bytes()
    registry = PARSERS.copy()
    app = import_module("logbridge.api").create_app(db)
    origin = "http://127.0.0.1"
    with import_module("fastapi.testclient").TestClient(app, base_url=origin) as client:
        token = client.get("/api/v1/imports/csrf").json()["token"]
        client.headers.update({"Origin": origin, "X-LogBridge-CSRF": token})
        yield client, db
    assert registry == PARSERS
    assert verify_event(db, event["event_id"]) == "verified"
    if db.read_bytes() != before:
        # Only the explicit retention test writes new synthetic evidence.
        assert (tmp_path / "retention-changed").exists()


def request_for(client, key="SPT"):
    groups = client.get(BASE).json()["groups"]
    group = next(g for g in groups if key in g["key_preview"])
    path = BASE + "/" + group["group_id"]
    report = client.get(path + "/suggestions").json()
    rule = report["detection"]
    manual = {"PORT": "source_port", "STATUS": "http_status"}
    return path, {
        "revision": report["revision"],
        "mappings": [
            {
                "position": f["position"],
                "key": f["key"],
                "target": f.get("target", manual.get(f["key"])),
            }
            for f in report["suggested"] + report["unresolved"]
        ],
        "settings": {
            "parser_id": "demo",
            "name": "Demo",
            "version": "1.0.0",
            "event_type": "example",
            "category": "example",
            "source_type": "lab",
            "prefix": rule["prefix"],
            "contains": rule["contains"],
            "confirm_metadata": True,
            "confirm_detection": True,
        },
    }


def post(client, path, data, status=200):
    response = client.post(path, json=data)
    assert response.status_code == status, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    assert len(response.content) <= 512 * 1024
    if data.get("preview_index") is None:
        assert not any(
            word in response.text
            for word in (
                "raw_log",
                "raw_record",
                "192.0.2.",
                "51234",
                "2026-12-",
                "forged",
            )
        )
    return response.json()


@pytest.mark.parametrize(
    ("key", "target", "outputs"),
    [
        ("SPT", "action", {"block", "allow"}),
        ("AUTH_RESULT", "outcome", {"success", "failure"}),
        ("HTTP_STATUS", "http_status", {200, 403}),
        ("PORT", "source_port", {80, 443}),
    ],
)
def test_group_draft(studio, key, target, outputs):
    client, _ = studio
    path, data = request_for(client, key)
    generated = post(client, path + "/generate-parser", data)
    data["mappings"].reverse()
    data["settings"]["contains"].reverse()
    assert generated == post(client, path + "/generate-parser", data)
    payload = (json.dumps(generated["definition"], indent=2) + "\n").encode()
    assert sha256(payload).hexdigest() == generated["definition_sha256"]
    parser = DeclarativeParser(parse_definition(payload))
    data["definition_sha256"] = generated["definition_sha256"]
    result = post(client, path + "/test-parser", data)
    assert result["passed"] and result["distinct"] == 2
    assert result["total"] == result["parsed"] == (2 if key == "PORT" else 3)
    assert result["other_groups_checked"] == 3 and result["synthetic_checked"] == 6
    assert result["warning_count"] == (1 if key == "AUTH_RESULT" else 0)
    assert result["unmapped_fields"] == (2 if key == "PORT" else 0)
    assert "preview" not in result
    observed = set()
    for index in range(result["total"]):
        event = post(client, path + "/test-parser", {**data, "preview_index": index})[
            "preview"
        ]
        assert event["raw_log"] in SOURCE.read_text()
        assert parser.parse(event["raw_log"]).to_dict()[target] == event[target]
        observed.add(event[target])
        if key == "HTTP_STATUS":
            assert event["normalized_timestamp"].endswith("+00:00")
        if event["validation_warnings"]:
            assert event["normalized_timestamp"] is None and event["original_timestamp"]
    assert observed == outputs


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("parser_id", "ssh"),
        ("parser_id", "auto"),
        ("parser_id", "lab-firewall"),
        ("parser_id", "../forged"),
        ("version", "forged"),
        ("version", "1..0"),
        ("version", ""),
        ("category", " "),
        ("confirm_detection", False),
        ("confirm_metadata", False),
        ("confirm_detection", 1),
        ("prefix", "SRC=192.0.2."),
        ("contains", [" DST="]),
        ("contains", [" DST=", " DST="]),
        ("contains", [" DST=", " PROTO=TCP"]),
        ("contains", ["x"] * 9),
        ("values", {"DENY": "allow"}),
        ("name", "x" * 129),
        ("regex", ".*"),
    ],
)
def test_invalid_settings(studio, name, value):
    client, _ = studio
    path, data = request_for(client)
    data["settings"][name] = value
    assert "error" in post(client, path + "/generate-parser", data, 422)


def test_revision_revalidation_and_other_groups(studio, tmp_path):
    client, db = studio
    path, data = request_for(client)
    generate = path + "/generate-parser"
    test = path + "/test-parser"
    generated = post(client, generate, data)
    check = {**data, "definition_sha256": generated["definition_sha256"]}
    post(client, test, {**check, "preview_index": 3}, 422)
    post(client, test, {**check, "definition_sha256": "0" * 64}, 409)
    post(client, test, {**check, "definition": generated["definition"]}, 422)
    for uri, body in ((generate, data), (test, check)):
        post(client, uri, {**body, "valid": True}, 422)
        post(client, uri, {**body, "mappings": body["mappings"][:-1]}, 422)
        forged = [dict(m) for m in body["mappings"]]
        forged[0]["target"] = "destination_ip"
        assert (
            post(client, uri, {**body, "mappings": forged}, 422)["error"]["code"]
            == "duplicate_target"
        )
    source = tmp_path / "retention-changed"
    source.write_text(SOURCE.read_text().splitlines()[0] + " EXTRA=private\n")
    retain(db, source)
    result = post(client, test, check)
    assert result["potential_false_positives"] == 1 and not result["passed"]
    retain(db)
    before = db.read_bytes()
    post(client, generate, data, 409)
    post(client, test, check, 409)
    assert db.read_bytes() == before


@pytest.mark.parametrize("route", ["generate-parser", "test-parser"])
def test_protected(studio, route):
    client, _ = studio
    path, data = request_for(client)
    endpoint = path + "/" + route
    for header, value, status in (
        ("Origin", "http://example.invalid", 403),
        ("Host", "example.invalid", 400),
        ("X-LogBridge-CSRF", "invalid", 403),
        ("Content-Type", "text/plain", 415),
    ):
        assert (
            client.post(endpoint, json=data, headers={header: value}).status_code
            == status
        )
    for content in (b"x" * 16385, iter([b"x" * 9000] * 2)):
        assert (
            client.post(
                endpoint, content=content, headers={"Content-Type": "application/json"}
            ).status_code
            == 413
        )
    post(client, endpoint + "?db=forged", data, 422)


def test_sample_tests_cannot_establish_endpoint_direction() -> None:
    """Both assignments agree with their own extraction rules, only one with the source."""
    page = page_for(
        "SYN-FW|192.0.2.10|198.51.100.1|DENY",
        "SYN-FW|192.0.2.11|198.51.100.2|ALLOW",
    )
    labels = load_expectations(ROOT / "semantic-validation/endpoints.json")
    endpoints = ["source_ip", "destination_ip"]
    for roles in (endpoints, endpoints[::-1]):
        draft = build(page, [None, *roles, "action"])
        report = run_parser_tests(draft, page, [], preview_index=0)
        assert report["passed"]
        assert report["field_mismatches"] == report["warning_count"] == 0
        preview = report["preview"]
        assert preview[roles[0]] == "192.0.2.10"
        assert preview[roles[1]] == "198.51.100.1"

        independent = validate_samples(
            DeclarativeParser(draft.definition).parse, labels
        )
        assert independent["status"] == ("passed" if roles == endpoints else "failed")
        assert independent["mismatches"] == (0 if roles == endpoints else 4)
