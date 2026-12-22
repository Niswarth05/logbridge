"""Independent labels, comparison behavior, CLI contract and synthetic fault controls."""

import json
import subprocess
import sys
from dataclasses import replace
from ipaddress import ip_address

import pytest
from benchmarks.semantic_validation import LAB, run

from logbridge.event import Event
from logbridge.expectations import (
    MAX_BYTES,
    MAX_SAMPLES,
    load_expectations,
    parse_expectations,
)
from logbridge.parsers import ParseError
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.definition import parse_definition
from logbridge.semantic_validation import validate_samples


def document(expected, *, fields=None, record="SYN", name="one"):
    return {
        "schema_version": 1,
        "fields": fields if fields is not None else list(expected),
        "samples": [{"id": name, "record": record, "expected": expected}],
    }


def labels(doc):
    return parse_expectations(json.dumps(doc).encode())


def event(raw, **fields):
    return Event(
        raw_log=raw,
        category="network",
        event_type="connection",
        source_type="sample",
        parser_id="test",
        parser_version="1",
        **fields,
    )


def cli(tmp_path, parser, expectations, *options):
    return subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "logbridge",
            "parser",
            "validate-semantics",
            LAB / parser,
            LAB / expectations,
            *options,
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_independent_mutation_benchmark():
    report = run()
    rows = {row["case"]: row for row in report["cases"]}
    assert {
        key: row["fields_failed"]
        for key, row in rows.items()
        if row["status"] == "failed"
    } == {
        "reversed_ips": ["destination_ip", "source_ip"],
        "reversed_ports": ["destination_port", "source_port"],
        "inverted_actions": ["action"],
        "missing_destination": ["destination_ip"],
        "outcome": ["outcome"],
        "status": ["http_status"],
        "protocol": ["network_protocol"],
        "epoch_units": ["normalized_timestamp"],
    }
    assert all(
        rows[name]["status"] == "passed"
        for name in ("firewall", "flow", "authentication", "gateway")
    )
    for suffix in ("", "_reversed"):
        assert rows["sparse" + suffix]["status"] == "partially_assessed"
        assert rows["empty" + suffix]["status"] == "unassessed"
    assert report["faulty"] == 10 and report["correct"] == 6
    assert report["detected"] == 8 and report["decisive"] == 12
    assert report["false_positives"] == report["false_passes"] == 0
    assert report["false_negatives_including_abstentions"] == 2
    assert (report["compared"], report["total"]) == (86, 102)


@pytest.mark.parametrize(
    "definition,expectations,code,status",
    [
        ("correct.json", "endpoints.json", 0, "passed"),
        ("reversed.json", "endpoints.json", 1, "failed"),
        ("correct.json", "sparse.json", 3, "partially_assessed"),
    ],
)
def test_cli_deterministic_read_only(tmp_path, definition, expectations, code, status):
    result = cli(tmp_path, definition, expectations, "--json")
    assert result.returncode == code and not result.stderr
    assert result.stdout == cli(tmp_path, definition, expectations, "--json").stdout
    assert len(result.stdout.splitlines()) == 1
    assert not list(tmp_path.iterdir())
    assert "SYN-FW" not in result.stdout and "event_id" not in result.stdout
    report = json.loads(result.stdout)
    assert report["status"] == status
    if code == 1:
        assert report["samples"][0]["fields"]["source_ip"] == {
            "status": "failed",
            "expected": "192.0.2.10",
            "actual": "198.51.100.1",
        }
    if code == 3:
        assert report["compared"] == 1 and report["total"] == 6
        assert report["samples"][1]["status"] == "unassessed"
        assert "192.0.2." not in result.stdout


def test_cli_readable_and_invalid_input(tmp_path):
    shown = cli(tmp_path, "reversed.json", "endpoints.json")
    assert shown.returncode == 1 and not shown.stderr
    assert (
        'source_ip: failed (expected "192.0.2.10", actual "198.51.100.1")'
        in shown.stdout
    )
    path = tmp_path / "samples.json"
    path.write_text(json.dumps(document({}, fields=["source_ip"])))
    result = cli(tmp_path, "correct.json", path)
    assert result.returncode == 3 and "unassessed (no label)" in result.stdout
    path.write_text(
        json.dumps(document({"source_ip": "PRIVATE"}, record="DO-NOT-ECHO"))
    )
    for bad in (path, tmp_path / "absent"):
        result = cli(tmp_path, "correct.json", bad, "--json")
        assert result.returncode == 2 and not result.stdout
        assert "Traceback" not in result.stderr and "PRIVATE" not in result.stderr
        assert "DO-NOT-ECHO" not in result.stderr
        assert (
            "Sample 1.expected.source_ip" if bad == path else "Cannot read"
        ) in result.stderr


def test_native_explicit_definition_compares_addresses_and_instants():
    definition = {
        "schema_version": 2,
        "parser_id": "test-native",
        "version": "1",
        "description": "Synthetic example",
        "name": "Test",
        "detect": {"mode": "explicit"},
        "extract": {
            "kind": "csv",
            "delimiter": ",",
            "fields": ["peer", "time"],
            "headers": [],
        },
        "event": {"category": "network", "event_type": "flow", "source_type": "lab"},
        "mappings": [
            {"source": "peer", "target": "source_ip", "type": "ip", "required": True},
            {
                "source": "time",
                "target": "timestamp",
                "type": "timestamp",
                "required": True,
            },
        ],
    }
    parser = DeclarativeParser(parse_definition(json.dumps(definition).encode()))
    doc = document(
        {
            "source_ip": "2001:0db8:0000::1",
            "normalized_timestamp": "2024-01-01T05:30:00.100000+05:30",
            "http_status": None,
        },
        record="2001:db8::1,2024-01-01T00:00:00.1Z\r\n",
    )
    assert validate_samples(parser.parse, labels(doc))["status"] == "passed"
    doc["samples"][0]["expected"]["normalized_timestamp"] = (
        "2024-01-01T00:00:00.100001Z"
    )
    assert validate_samples(parser.parse, labels(doc))["mismatches"] == 1


def test_null_omitted_missing_and_type_confusion():
    doc = document(
        {
            "http_status": None,
            "invalid_user": False,
            "username": "alice",
            "response_body_bytes": 0,
            "action": "allow",
        }
    )

    def parse(raw):
        return event(
            raw,
            http_status=403,
            invalid_user=0,
            response_body_bytes=False,
            action="ALLOW",
        )

    report = validate_samples(parse, labels(doc))
    assert report["mismatches"] == 5
    fields = report["samples"][0]["fields"]
    assert (
        fields["http_status"]["expected"] is None
        and fields["http_status"]["actual"] == 403
    )
    assert fields["username"]["actual"] is None
    assert (
        validate_samples(event, labels(document({"invalid_user": None})))["status"]
        == "passed"
    )


def test_rejected_labeled_record_cannot_satisfy_null_and_next_record_is_checked():
    doc = document({"source_port": None})
    doc["samples"].extend(
        [
            {"id": "two", "record": "second", "expected": {"source_port": None}},
            {"id": "three", "record": "unlabeled", "expected": {}},
        ]
    )

    def parse(raw):
        if raw == "SYN":
            raise ParseError("Sensitive diagnostic")
        assert raw == "second"
        return event(raw)

    report = validate_samples(parse, labels(doc))
    assert report["status"] == "failed" and report["parse_errors"] == 1
    assert report["compared"] == 1 and report["total"] == 3
    first, second, last = report["samples"]
    assert first["parse_error"] and first["status"] == "failed"
    assert first["fields"]["source_port"] == {"expected": None, "status": "unassessed"}
    assert second["status"] == "passed" and last["status"] == "unassessed"
    assert "Sensitive" not in json.dumps(report)


def test_partial_mismatch_takes_precedence_and_no_evidence_never_passes():
    sparse = load_expectations(LAB / "sparse.json")
    assert validate_samples(event, sparse)["status"] == "failed"
    no_labels = replace(sparse, samples=sparse.samples[1:])
    assert validate_samples(event, no_labels)["status"] == "unassessed"


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_port", True),
        ("source_port", "443"),
        ("source_port", 65536),
        ("destination_port", -1),
        ("http_status", 99),
        ("http_status", 600),
        ("invalid_user", 1),
        ("response_body_bytes", 1.0),
        ("response_body_bytes", 2**63),
        ("source_ip", "bad"),
        ("destination_ip", 1),
        ("action", {}),
        ("category", None),
        ("normalized_timestamp", "2024-02-30T00:00:00Z"),
        ("normalized_timestamp", "2024-01-01T00:00:00"),
        ("normalized_timestamp", "2024-01-01T00:00:00-00:00"),
        ("normalized_timestamp", "2024-01-01T00:00:00+01:60"),
        ("normalized_timestamp", "2024-01-01T00:00:00.0000001Z"),
        ("normalized_timestamp", "0001-01-01T00:00:00+23:30"),
        ("username", "\ud800"),
        ("outcome", "\x1b[32m"),
        ("raw_log", "secret"),
        ("event_id", None),
        ("processed_at", None),
        ("typo", "x"),
    ],
)
def test_invalid_or_unsupported_label(field, value):
    with pytest.raises(ValueError):
        labels(document({field: value}))


@pytest.mark.parametrize(
    "payload",
    [
        b"\xff",
        b"{}",
        b"null",
        b"[]",
        b'{"x":NaN}',
        b'{"x":Infinity}',
        b"[" * 1500 + b"]" * 1500,
        b"1" * 5000,
        b" " * (MAX_BYTES + 1),
        b'{"schema_version":1,"fields":["action"],"samples":[{"id":"a","record":"r","expected":{"action":"a","action":"b"}}]}',
    ],
)
def test_bad_json(payload):
    with pytest.raises(ValueError):
        parse_expectations(payload)


@pytest.mark.parametrize(
    "patch",
    [
        {"schema_version": True},
        {"schema_version": 2},
        {"samples": []},
        {"samples": [{}]},
        {"fields": ["action", "action"]},
        {"fields": [[]]},
        {"fields": []},
        {"fields": ["username"]},
        {"samples": [{}] * (MAX_SAMPLES + 1)},
        {"mappings": []},
    ],
)
def test_bad_schema(patch):
    with pytest.raises(ValueError):
        labels(document({"action": "allow"}) | patch)


@pytest.mark.parametrize(
    "patch",
    [
        {"id": "bad\nname"},
        {"id": "x" * 65},
        {"record": "a\nb"},
        {"record": None},
        {"record": "a\x00b"},
        {"record": "λ" * 32769},
        {"expected": []},
        {"unexpected": 0},
    ],
)
def test_bad_sample(patch):
    doc = document({"action": "allow"})
    doc["samples"][0].update(patch)
    with pytest.raises(ValueError):
        labels(doc)


def test_duplicate_ids_records_and_symlinks(tmp_path):
    doc = document({"action": "allow"})
    row = doc["samples"][0]
    for change in ({"record": "other"}, {"id": "two", "record": "SYN\r\n"}):
        with pytest.raises(ValueError):
            labels(doc | {"samples": [row, row | change]})
    path = tmp_path / "link"
    path.symlink_to(LAB / "endpoints.json")
    with pytest.raises(ValueError, match="regular file"):
        load_expectations(path)
    path = tmp_path / "too-large"
    path.write_bytes(b" " * (MAX_BYTES + 1))
    with pytest.raises(ValueError, match="limit"):
        load_expectations(path)


@pytest.mark.parametrize("address", ["192.0.2.1", "2001:0db8:0:0:0:0:0:1"])
def test_direction_is_per_pair_and_uses_canonical_labels(address):
    ip = "2001:db8::1" if ":" in address else address
    expected = dict(
        source_ip=address,
        destination_ip=ip,
        source_port=0,
        destination_port=443,
        action="block",
    )
    report = validate_samples(
        lambda raw: event(
            raw,
            source_ip=ip_address(ip),
            destination_ip=ip_address(ip),
            source_port=0,
            destination_port=443,
            action="block",
        ),
        labels(document(expected)),
    )
    assert report["status"] == "partially_assessed"
    assert report["compared"] == report["total"] == 5 and report["mismatches"] == 0
    assert [w["fields"] for w in report["direction_warnings"]] == [
        ["source_ip", "destination_ip"]
    ]
    row = report["samples"][0]
    assert row["status"] == "partially_assessed"
    for name in expected:
        assert row["fields"][name]["status"] == (
            "partially_assessed" if name.endswith("_ip") else "passed"
        )


def test_missing_labels_cannot_supply_a_contrast_or_hide_mismatches():
    expected = dict(source_port=53, destination_port=53, action="block")
    doc = document(expected)
    doc["samples"].append(
        {"id": "two", "record": "second", "expected": {"source_port": 80}}
    )

    def parse(raw):
        return (
            event(raw, **expected)
            if raw == "SYN"
            else event(raw, source_port=80, destination_port=443)
        )

    report = validate_samples(parse, labels(doc))
    assert report["status"] == "partially_assessed" and report["compared"] == 4
    assert report["direction_warnings"][0]["fields"] == [
        "source_port",
        "destination_port",
    ]
    assert report["samples"][1]["fields"]["destination_port"] == {
        "status": "unassessed"
    }
    doc["samples"][1]["expected"]["source_port"] = 81
    failed = validate_samples(parse, labels(doc))
    assert failed["status"] == "failed" and failed["mismatches"] == 1
    assert failed["samples"][1]["fields"]["source_port"]["status"] == "failed"


def test_explicit_absence_is_distinct_from_an_observed_port():
    expected = {"source_port": 1234, "destination_port": None}
    report = validate_samples(
        lambda raw: event(raw, source_port=1234), labels(document(expected))
    )
    assert report["status"] == "passed" and not report.get("direction_warnings")


def test_both_pairs_indistinguishable_and_wrong_action():
    expected = dict(
        source_port=53, destination_port=53, source_ip="::1", destination_ip="::1"
    )
    doc = document(dict(expected, action="block"))
    report = validate_samples(
        lambda raw: event(
            raw,
            source_ip=ip_address("::1"),
            destination_ip=ip_address("::1"),
            source_port=53,
            destination_port=53,
            action="allow",
        ),
        labels(doc),
    )
    assert report["status"] == "failed" and report["mismatches"] == 1
    assert len(report["direction_warnings"]) == 2
    assert report["samples"][0]["fields"]["action"]["status"] == "failed"


@pytest.mark.parametrize("definition", ["correct.json", "reversed.json"])
def test_cli_identical_addresses_need_distinct_labels(tmp_path, definition):
    path = tmp_path / "identical.json"
    path.write_text(
        json.dumps(
            document(
                dict(
                    source_ip="192.0.2.10", destination_ip="192.0.2.10", action="block"
                ),
                record="SYN-FW|192.0.2.10|192.0.2.10|DENY",
            )
        )
    )
    human = cli(tmp_path, definition, path)
    result = cli(tmp_path, definition, path, "--json")
    assert human.returncode == result.returncode == 3
    warning = json.loads(result.stdout)["direction_warnings"][0]
    assert warning["message"] in human.stdout
    assert "different" in human.stdout and "SYN-FW" not in human.stdout


def test_unpaired_labels_on_different_rows_do_not_establish_direction():
    doc = document({"source_port": 443}, fields=["source_port", "destination_port"])
    doc["samples"].append(
        {"id": "two", "record": "second", "expected": {"destination_port": 80}}
    )
    report = validate_samples(
        lambda raw: event(raw, source_port=443, destination_port=80), labels(doc)
    )
    assert report["status"] == "partially_assessed" and report["compared"] == 2
    assert "never labeled together" in report["direction_warnings"][0]["message"]


def test_equal_ports_do_not_hide_an_endpoint_mismatch():
    doc = document({"source_port": 53, "destination_port": 53})
    report = validate_samples(
        lambda raw: event(raw, source_port=54, destination_port=53), labels(doc)
    )
    assert report["status"] == "failed" and report["mismatches"] == 1
    fields = report["samples"][0]["fields"]
    assert fields["source_port"]["status"] == "failed"
    assert fields["destination_port"]["status"] == "partially_assessed"
