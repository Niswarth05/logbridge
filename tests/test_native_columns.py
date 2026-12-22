"""Synthetic positional evidence, strict CSV dialects and Studio lifecycle."""

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest
from benchmarks.real.corpus import FLOW, Record
from benchmarks.real.workflow import reference, train

from logbridge import registry_storage
from logbridge.activation import transition
from logbridge.cli import main
from logbridge.fingerprint import structural_fingerprint
from logbridge.mapping_validation import Assignment, InvalidDraft, validate_mappings
from logbridge.parser_generation import ParserSettings, generate_parser
from logbridge.parsers import ParseError
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.definition import DefinitionError, parse_definition
from logbridge.parsers.registry import UnrecognizedFormat, record_parser
from logbridge.registry_runtime import load_snapshot
from logbridge.storage import verify_event
from logbridge.tabular import PositionSchema, columns
from logbridge.unknown_analysis import native_layouts
from logbridge.unknown_queries import suggestions
from test_activation import _change
from test_registration import register, snapshot
from test_registration import studio as studio

ROOT = Path(__file__).resolve().parents[1] / "datasets/samples"
CSV = (ROOT / "native-columns.csv").read_text().splitlines(keepends=True)
TSV = (ROOT / "native-columns.tsv").read_text().splitlines(keepends=True)
HEADER = "SRC,DST,Destination Port,Protocol,Note,Spare"
ZEEK = "#separator \\x09\n#fields\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tlabels"
SETTINGS = ParserSettings(
    "native", "Native", "1.0.0", "network", "flow", "lab", "", (), True, True
)


def page(lines):
    return {
        "group": {"group_id": "test", "fingerprint_version": 1},
        "total": len(lines),
        "revision": "revision",
        "samples": [dict(raw_record=raw) for raw in lines],
    }


@pytest.mark.parametrize("delimiter", [",", "|", "\t"])
def test_native_cells(delimiter):
    raw = (
        delimiter.join(["", '"a' + delimiter + 'b"', '"one ""quote"""', "", "  ", ""])
        + "\r\n"
    )
    assert columns(raw, delimiter) == (
        "",
        "a" + delimiter + "b",
        'one "quote"',
        "",
        "  ",
        "",
    )
    assert len(columns(delimiter * 63 + "end", delimiter)) == 64
    with pytest.raises(ParseError, match="64"):
        columns(delimiter * 64 + "end", delimiter)


@pytest.mark.parametrize(
    "record",
    [
        '"open,field',
        'a,"line\nb"',
        'a,"line\rb"',
        'a,b"c',
        '"a"unexpected,b',
        "a,\x00b",
        "a," + "€" * 22000,
    ],
)
def test_malformed_and_multiline(record):
    with pytest.raises(ParseError) as exc:
        columns(record, ",")
    if "\n" in record or "\r" in record:
        assert "Multiline" in str(exc.value)


def test_candidate_ambiguity_headers_and_empty_support():
    assert native_layouts(["a,b|c", "d,e|f"])["status"] == "ambiguous_layout"
    assert native_layouts(["a,b,c", "d,e"])["status"] == "conflicting_layouts"
    assert native_layouts(["x,y", "x,y\n"])["status"] == "insufficient_evidence"
    assert native_layouts(["a,b", "c,d"])["candidates"][0]["possible_headers"] == 2
    report = native_layouts(CSV + [CSV[0]])
    assert report["status"] == "inferred"
    item = report["candidates"][0]
    assert item["delimiter"] == "," and item["column_count"] == 6
    assert item["fields"][0]["types"] == {"ipv4": 2, "ipv6": 1}
    assert item["fields"][5]["empty"] == item["support"] == 3
    assert "192.0.2" not in json.dumps(report)
    with pytest.raises(ValueError):
        native_layouts(["x"] * 17)
    assert (
        structural_fingerprint(CSV[0])
        == "363609d9136bae0e406218899992316c752d74592342825330f6fe3e009a6f4e"
    )


@pytest.mark.parametrize(
    "header",
    [
        "#separator \\x2c\n#fields\ta\tb",
        "#fields\tx\ty\n#fields\ta\tb",
        "#unknown\ta\tb",
        "#fields\ta\tb\n#types\tstring",
        "a\ta",
        "a\tb\tc",
        "a\t<img>",
        "a\tb\nvalue",
        "x" * 8193,
    ],
)
def test_untrusted_metadata(header):
    with pytest.raises(ParseError):
        PositionSchema("\t", header).labels(2)


def test_confirmed_labels_never_promote_position_or_incompatible_cells():
    assert not suggestions(page(CSV), PositionSchema(","))["suggested"]
    schema = PositionSchema(",", HEADER)
    report = suggestions(page(CSV), schema)
    assert [f["target"] for f in report["suggested"]] == [
        "source_ip",
        "destination_ip",
        "destination_port",
        "network_protocol",
    ]
    cols = page(["192.0.2.1|198.51.100.2|70000", "192.0.2.2|2001:db8::1|443"])
    pipe = PositionSchema("|", "SRC|Source IP|Destination Port")
    report = suggestions(cols, pipe)
    assert [r["reason"] for r in report["unresolved"]] == [
        "target_collision",
        "target_collision",
        "incompatible_type",
    ]
    choices = [
        Assignment(i, None, target)
        for i, target in enumerate(["source_ip", "destination_ip", None])
    ]
    assert validate_mappings(cols, choices, PositionSchema("|"))["valid"]
    invalid = validate_mappings(cols, choices, PositionSchema("|", automatic=True))
    assert invalid["errors"][0]["code"] == "weak_detection"
    with pytest.raises(InvalidDraft):
        validate_mappings(cols, choices, pipe)
    with pytest.raises(InvalidDraft):
        suggestions(page([HEADER, *CSV]), schema)
    with pytest.raises(InvalidDraft):
        suggestions(page(CSV), PositionSchema("|"))


def test_generated_explicit_and_flow_dialects():
    schema = PositionSchema(",", HEADER)
    choices = tuple(
        Assignment(i, key, role)
        for i, (key, role) in enumerate(
            zip(
                HEADER.split(","),
                [
                    "source_ip",
                    "destination_ip",
                    "destination_port",
                    "network_protocol",
                    None,
                    None,
                ],
                strict=True,
            )
        )
    )

    def generate(items):
        return generate_parser(
            page(CSV), "test", "revision", items, replace(SETTINGS, positional=schema)
        )

    draft = generate(choices)
    assert draft.payload == generate(choices[::-1]).payload
    parser = DeclarativeParser(draft.definition)
    assert not parser.detect(CSV[0])
    event = parser.parse(CSV[0])
    assert event.raw_log == CSV[0] and event.destination_port == 443
    assert event.unmapped_fields == {"field_4": ('edge, "west"',), "field_5": ("",)}
    for raw in [
        HEADER,
        CSV[0].strip()[:-1],
        CSV[0].strip() + ",",
        CSV[0].replace("443", "65536"),
    ]:
        with pytest.raises(ParseError):
            parser.parse(raw)
    spec = json.loads(draft.payload)
    for change in (
        {"detect": {"mode": "flow"}},
        {"detect": {"mode": "regex"}},
        {"schema_version": 1},
        {"extract": {**spec["extract"], "delimiter": ";"}},
    ):
        with pytest.raises(DefinitionError):
            parse_definition(json.dumps({**spec, **change}).encode())
    schema = PositionSchema("\t", ZEEK, True)
    headers = schema.labels(6)
    choices = [
        Assignment(i, key, target)
        for i, (key, target) in enumerate(
            zip(
                headers,
                [
                    "source_ip",
                    "source_port",
                    "destination_ip",
                    "destination_port",
                    "network_protocol",
                    None,
                ],
                strict=True,
            )
        )
    ]
    validation = validate_mappings(page(TSV), choices, schema)
    assert [d["decision"] for d in validation["fields"]] == ["manual"] * 4 + [
        "accepted",
        "unmapped",
    ]
    flow = generate_parser(
        page(TSV), "test", "revision", choices, replace(SETTINGS, positional=schema)
    )
    parser = DeclarativeParser(flow.definition)
    assert parser.detect(TSV[1])
    assert parser.parse(TSV[0]).unmapped_fields["field_5"] == ("-   benign   -",)
    for bad in ("tcp", "52001", "192.0.2.1", "198.51.100.2", "443"):
        assert not parser.detect(TSV[0].replace(bad, "invalid"))
    assert not parser.detect("#fields\t" + TSV[1])


def test_native_flow_workflow_with_immutable_history(tmp_path):
    rows = [
        Record(
            f"1234.1\tid{p}\t192.0.2.1\t{p}\t198.51.100.2\t443\ttcp\t-   lab\n",
            "network",
            "case",
        )
        for p in range(5000, 5006)
    ]
    annotated = [replace(r, fields=reference(FLOW, r)) for r in rows]
    schema = PositionSchema("\t", ZEEK.replace("#fields\t", "#fields\tts\tuid\t"), True)
    report, registry = train(
        tmp_path / "native.db", FLOW, annotated, adapted=False, schema=schema
    )
    assert report["rollback"] and report["preserved"]
    assert report["versions"][1]["linked"] == 5
    assert report["manual_assignments"] == 4
    assert record_parser("auto", registry)(rows[0].raw).source_port == 5000


def test_columns_api_and_legacy_registration(studio, monkeypatch, capsys):
    client, db = studio
    original = registry_storage._SCHEMA
    legacy = original[0].replace("schema_version IN (1,2)", "schema_version=1")
    monkeypatch.setattr(registry_storage, "_SCHEMA", (legacy, *original[1:]))
    assert register(client).status_code == 200
    transition(db, _change(db))
    old = registry_storage.export_registered(db, "demo", "1.0.0")
    monkeypatch.setattr(registry_storage, "_SCHEMA", original)
    assert (
        main(
            [
                "parse",
                str(ROOT / "native-columns.csv"),
                "--parser",
                "auto",
                "--db",
                str(db),
                "--retain-unknown",
            ]
        )
        == 1
    )
    capsys.readouterr()
    before = snapshot(db)
    path = "/api/v1/unknown/groups/v1-" + structural_fingerprint(CSV[0])
    report = client.get(path + "/analysis").json()
    assert (
        main(
            [
                "unknown",
                "analyze",
                path.rsplit("/", 1)[1],
                "--db",
                str(db),
                "--columns",
                "--json",
            ]
        )
        == 0
    )
    cli = json.loads(capsys.readouterr().out)
    assert cli["candidates"] == report["native"][
        "candidates"
    ] and "192.0.2." not in json.dumps(cli)
    assert report["native"]["status"] == "inferred"
    body = {
        "revision": report["revision"],
        "positional": {
            "delimiter": ",",
            "header": HEADER,
            "automatic": False,
            "confirmed": True,
        },
    }

    def post(**kwargs):
        return client.post(path + "/columns", json={**body, **kwargs})

    assert post(revision="a" * 64).status_code == 409
    assert post(evidence=True).status_code == 422
    assert (
        post(positional={**body["positional"], "confirmed": False}).status_code == 422
    )
    for headers in (
        {"Origin": "http://outside.invalid"},
        {"X-LogBridge-CSRF": "invalid"},
    ):
        assert (
            client.post(path + "/columns", json=body, headers=headers).status_code
            == 403
        )
    response = post()
    assert response.status_code == 200 and "192.0.2." not in response.text
    review = response.json()
    body["mappings"] = [
        dict(position=f["position"], key=f["key"], target=f.get("target"))
        for f in review["suggested"] + review["unresolved"]
    ]
    assert client.post(path + "/validate-mappings", json=body).json()["valid"]
    body["settings"] = dict(
        parser_id="native",
        name="Test",
        category="network",
        event_type="flow",
        source_type="lab",
        version="1.0.0",
        prefix="",
        contains=[],
        confirm_detection=True,
        confirm_metadata=True,
    )
    rule = client.post(path + "/generate-parser", json=body).json()
    body["definition_sha256"] = rule["definition_sha256"]
    assert rule["definition"]["schema_version"] == 2
    tested = client.post(
        path + "/test-parser", json={**body, "preview_index": 0}
    ).json()
    assert tested["preview"]["raw_log"] in CSV
    assert snapshot(db) == before
    body.update(
        approved=True,
        acknowledge_semantic_risk=True,
        review_token=tested["review_token"],
    )
    with closing(sqlite3.connect(db)) as conn:
        assert registry_storage.legacy_registry(conn)
    # Fail after rebuilding the parent and before approval to prove atomic recovery.
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("""CREATE TRIGGER fail_approval BEFORE INSERT ON parser_approvals
                    BEGIN SELECT RAISE(ABORT,'test rollback'); END""")
    rejected = client.post(path + "/register-parser", json=body)
    assert rejected.status_code == 503
    with closing(sqlite3.connect(db)) as conn:
        assert registry_storage.legacy_registry(conn)
        conn.execute("DROP TRIGGER fail_approval")
    assert registry_storage.export_registered(db, "demo", "1.0.0") == old
    saved = client.post(path + "/register-parser", json=body)
    assert saved.status_code == 200 and saved.json()["schema_version"] == 2
    with closing(sqlite3.connect(db)) as conn:
        assert not registry_storage.legacy_registry(conn)
        assert not conn.execute("PRAGMA foreign_key_check").fetchall()
    assert registry_storage.export_registered(db, "demo", "1.0.0") == old
    assert snapshot(db) == before
    transition(db, _change(db, name="native"))
    registry = load_snapshot(db).parsers
    assert "demo" in registry
    with pytest.raises(UnrecognizedFormat):
        record_parser("auto", registry)(CSV[0])
    assert (
        main(
            [
                "parse",
                str(ROOT / "native-columns.csv"),
                "--parser",
                "native",
                "--db",
                str(db),
            ]
        )
        == 0
    )
    events = [json.loads(s) for s in capsys.readouterr().out.splitlines()]
    assert [e["raw_log"] for e in events] == CSV
    for event in events:
        assert verify_event(db, event["event_id"]) == "verified"
        assert event["definition_sha256"] == rule["definition_sha256"]


def test_embedded_pipe_and_timestamp_validation():
    rows = [
        '"192.0.2.1"|"web|zone"|2026-02-01T10:00:00|',
        '"2001:db8::1"|"edge|zone"|2026-02-02T10:00:00|',
    ]
    schema = PositionSchema("|", "SRC|Zone|Event Time|Extra")
    report = suggestions(page(rows), schema)
    assert [s["target"] for s in report["suggested"]] == [
        "source_ip",
        "original_timestamp",
    ]
    choices = [
        Assignment(i, key, target)
        for i, (key, target) in enumerate(
            zip(
                schema.labels(4),
                ("source_ip", None, "original_timestamp", None),
                strict=True,
            )
        )
    ]
    draft = generate_parser(
        page(rows), "test", "revision", choices, replace(SETTINGS, positional=schema)
    )
    assert draft.warnings[0]["code"] == "missing_timezone"
    parsed = DeclarativeParser(draft.definition).parse(rows[0])
    assert (
        parsed.original_timestamp == "2026-02-01T10:00:00"
        and not parsed.normalized_timestamp
    )
    assert parsed.unmapped_fields == {"field_1": ("web|zone",), "field_3": ("",)}


def test_fresh_services_exclude_near_copies(tmp_path):
    from zipfile import ZipFile

    from benchmarks.real.native import fresh_firewall

    prior = Record("5000,80,0,80,allow\n", "ports", "80")
    with ZipFile(tmp_path / "firewall.zip", "w") as archive:
        archive.writestr(
            "log2.csv",
            "a,b,c,d,e\n"
            + prior.raw
            + "5000,443,0,443,allow\n5001,80,0,80,deny\n5002,53,0,53,allow\n",
        )
    assert [r.cluster for r in fresh_firewall(tmp_path, [prior])] == ["53"]
