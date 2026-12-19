"""Stage 7A.3 frozen synthetic labels and draft execution across both schemas."""

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest

from logbridge.candidate_mapping import suggest_mappings
from logbridge.fingerprint import structural_fingerprint
from logbridge.mapping_validation import Assignment, InvalidDraft, validate_mappings
from logbridge.normalization import normalize_epoch
from logbridge.parser_generation import GenerationError, ParserSettings, generate_parser
from logbridge.parser_testing import run_parser_tests
from logbridge.parsers import ParseError
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.definition import DefinitionError, parse_definition
from logbridge.structural_groups import summarize
from logbridge.tabular import PositionSchema
from logbridge.unknown_analysis import analyze_samples
from logbridge.unknown_queries import draft_snapshot, suggestions
from logbridge.unknown_storage import RetentionPolicy, UnknownStore

FIXTURE = Path(__file__).parents[1] / "datasets/samples/semantic-mapping.json"
LABELS = json.loads(FIXTURE.read_text())
HEADER = "#path\tconn\n#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n#types\ttime\taddr\tport\taddr\tport\tenum"
ROWS = [
    "1700000000.123456\t192.0.2.1\t123\t198.51.100.1\t443\ttcp",
    "1700000001.000000\t2001:db8::1\t456\t2001:db8::2\t53\tudp",
]
SETTINGS = ParserSettings(
    "semantic", "Synthetic", "1.0.0", "network", "flow", "lab", "", (), True, True
)


def page(lines):
    return {
        "group": {"group_id": "test", "fingerprint_version": 1},
        "revision": "review",
        "total": len(lines),
        "samples": [{"raw_record": line} for line in lines],
    }


def choices(report):
    return [
        Assignment(f["position"], f.get("key"), f.get("target"))
        for f in report["suggested"] + report["unresolved"]
    ]


@pytest.mark.parametrize("records,expected", LABELS["cases"])
def test_annotated_fields(records, expected):
    report = suggest_mappings(analyze_samples(records, mapping_evidence=True))
    rows = sorted(
        report["suggested"] + report["unresolved"], key=lambda f: f["position"]
    )
    assert [r.get("target") for r in rows] == expected
    assert [r["key"] for r in rows] == [
        part.split("=")[0] for part in records[0].split()
    ]
    assert not any(r in json.dumps(report) for r in records)


@pytest.mark.parametrize("records,key,target", LABELS["optional"])
def test_annotated_optional(records, key, target):
    pairs = [("v1-" + structural_fingerprint(r), r) for r in records]
    data = summarize(pairs, pairs[0][0])
    (result,) = [r for r in data["families"][0]["optional_mappings"] if r["key"] == key]
    assert result.get("target") == target
    assert result["total"] == result["missing"] + result["present"] == len(set(records))
    if target:
        assert (
            result["present"],
            result["missing"],
            result["empty"],
            result["compatible"],
        ) == (3, 1, 1, 2)
    assert "192.0.2." not in json.dumps(result)


@pytest.mark.parametrize(
    "value,unit,expected",
    [
        ("-0.000001", "unix_seconds", "1969-12-31T23:59:59.999999+00:00"),
        ("0", "unix_seconds", "1970-01-01T00:00:00+00:00"),
        ("1700000000123", "unix_milliseconds", "2023-11-14T22:13:20.123000+00:00"),
        ("253402300799.999999", "unix_seconds", "9999-12-31T23:59:59.999999+00:00"),
        ("-62135596800000", "unix_milliseconds", "0001-01-01T00:00:00+00:00"),
    ],
)
def test_epoch_exact(value, unit, expected):
    assert normalize_epoch(value, unit).isoformat() == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "1e9",
        "+42",
        "0001",
        "１２",
        " 4",
        "1.",
        ".25",
        "nan",
        "253402300800",
        "-62135596801",
        "1.1234567",
        "1" * 65536,
    ],
)
def test_reject_invalid_seconds(value):
    with pytest.raises(ValueError):
        normalize_epoch(value, "unix_seconds")


def test_units_required_for_zeek_and_no_blind_roles():
    evidence = page(ROWS)
    assert not suggestions(evidence, PositionSchema("\t"))["suggested"]
    for bad in (
        HEADER.replace("conn", "http"),
        HEADER.replace("addr", "string"),
        HEADER.split("\n#types")[0],
    ):
        schema = PositionSchema("\t", bad)
        assert [r["target"] for r in suggestions(evidence, schema)["suggested"]] == [
            "network_protocol"
        ]
        with pytest.raises(InvalidDraft):
            suggestions(evidence, replace(schema, zeek_time=True))
    schema = PositionSchema("\t", HEADER)
    assert [i["position"] for i in suggestions(evidence, schema)["suggested"]] == [
        1,
        2,
        3,
        4,
        5,
    ]
    mixed = page([ROWS[0].replace("tcp", "icmp"), ROWS[1]])
    assert [i["position"] for i in suggestions(mixed, schema)["suggested"]] == [1, 3, 5]
    with pytest.raises(InvalidDraft):
        suggestions(page([ROWS[0], ROWS[0]]), schema)


def test_confirmed_time_v2():
    schema = PositionSchema("\t", HEADER, zeek_time=True)
    evidence = page(ROWS)
    review = suggestions(evidence, schema)
    assert [r["target"] for r in review["suggested"]] == [
        "original_timestamp",
        "source_ip",
        "source_port",
        "destination_ip",
        "destination_port",
        "network_protocol",
    ]
    assert all(r["basis"] == "confirmed_header" for r in review["suggested"])
    assert review["suggested"][0]["timestamp_unit"] == "unix_seconds"
    mapped = choices(review)
    assert not validate_mappings(evidence, mapped, replace(schema, zeek_time=False))[
        "valid"
    ]
    draft = generate_parser(
        evidence, "test", "review", mapped, replace(SETTINGS, positional=schema)
    )
    assert run_parser_tests(draft, evidence, [])["passed"]
    parser = DeclarativeParser(parse_definition(draft.payload))
    event = parser.parse(ROWS[0])
    assert event.original_timestamp == "1700000000.123456"
    assert event.normalized_timestamp.isoformat() == "2023-11-14T22:13:20.123456+00:00"
    assert event.raw_log == ROWS[0]
    with pytest.raises(ParseError):
        parser.parse(ROWS[0].replace("1700000000.123456", "1700000000.1234567"))


def test_optional_generation_and_epoch_v1(tmp_path):
    db = tmp_path / "variant.db"
    lines = [
        "LAB-FW seq=1 timestampMs=1700000000123 srcaddr=192.0.2.1",
        "LAB-FW seq=2 timestampMs=1700000000456 srcaddr=192.0.2.2",
        "LAB-FW seq=3 timestampMs=1700000000789",
    ]
    with closing(sqlite3.connect(db)) as conn:
        store = UnknownStore(conn, RetentionPolicy())
        for index, line in enumerate(lines):
            store.retain(
                line.encode(),
                received_at=datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=index),
                source_type="file",
            )
    before = sha256(db.read_bytes()).digest()
    gid = "v1-" + structural_fingerprint(lines[0])
    evidence, _, _ = draft_snapshot(db, gid, "semantic", controls=False)
    assert evidence["optional_keys"] == {"srcaddr"}
    mapped = choices(suggestions(evidence))
    cfg = replace(SETTINGS, prefix="LAB-FW ")
    # A detection boundary could require the key even after its mapping is rejected.
    without_address = [
        replace(m, target=None) if m.key == "srcaddr" else m for m in mapped
    ]
    for assignments in (mapped, without_address):
        with pytest.raises(GenerationError, match="optional"):
            generate_parser(
                evidence,
                gid,
                evidence["revision"],
                assignments,
                replace(cfg, contains=(" srcaddr=",)),
            )
    draft = generate_parser(evidence, gid, evidence["revision"], mapped, cfg)
    assert run_parser_tests(draft, evidence, [])["passed"]
    parsed = DeclarativeParser(draft.definition).parse(lines[-1])
    assert parsed.source_ip is None and parsed.original_timestamp == "1700000000789"
    assert parsed.normalized_timestamp.microsecond == 789000
    spec = json.loads(draft.payload)
    spec["mappings"][0]["type"] = "epoch_guess"
    with pytest.raises(DefinitionError):
        parse_definition(json.dumps(spec).encode())
    assert sha256(db.read_bytes()).digest() == before


def test_alias_collision_and_generic_header():
    data = page(["192.0.2.1,invalid,200,404", "2001:db8::1,invalid,204,403"])
    review = suggestions(
        data,
        PositionSchema(",", "Source IP,source-ip,HTTP Response Status Code,STATUS"),
    )
    assert [r["reason"] for r in review["unresolved"]] == [
        "target_collision",
        "target_collision",
        "ambiguous_role",
    ]
    assert review["suggested"][0]["target"] == "http_status"
    assert review["suggested"][0]["alias"] == "HTTP_RESPONSE_STATUS_CODE"
