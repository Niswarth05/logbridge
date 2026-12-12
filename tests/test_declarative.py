"""Declarative parser fixtures, validation, and ingestion integration."""

import json
import re
import signal
import socket
import subprocess
import sys
from pathlib import Path
from select import select
from time import monotonic, sleep

import pytest

from logbridge.collector_storage import load_tcp_provenance, load_udp_provenance
from logbridge.parsers import ParseError
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.definition import (
    MAX_DEFINITION_BYTES,
    MAX_FIELDS,
    MAX_RECORD_BYTES,
    DefinitionError,
    load_definition,
)
from logbridge.parsers.registry import load_parser_registry, record_parser
from logbridge.storage import load_event, load_event_with_digest, verify_event

_SAMPLES = Path(__file__).resolve().parents[1] / "datasets" / "samples"
_LAB = _SAMPLES / "declarative"
_DEFINITIONS = _LAB / "definitions"
_EXPECTED = json.loads((_LAB / "expected.json").read_text(encoding="utf-8"))
_WAIT = 10


def _definition(name: str) -> Path:
    return _DEFINITIONS / f"lab-{name}.json"


def _config(name: str = "firewall") -> dict:
    return json.loads(_definition(name).read_text(encoding="utf-8"))


def _parser(name: str) -> DeclarativeParser:
    return DeclarativeParser(load_definition(_definition(name)))


def _save_config(path: Path, content: dict) -> Path:
    path.write_text(json.dumps(content), encoding="utf-8")
    return path


def _cli(*args: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "logbridge", *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=_WAIT,
    )


def _events(result: subprocess.CompletedProcess[str]) -> list[dict]:
    return [json.loads(line) for line in result.stdout.splitlines()]


def _assert_expected(event: dict, raw: str, parser_id: str) -> None:
    assert event["parser_id"] == parser_id
    assert event["raw_log"] == raw
    expected = _EXPECTED[parser_id]
    assert {field: event[field] for field in expected} == expected


@pytest.mark.parametrize("name", ["firewall", "gateway", "auth"])
def test_example_definitions_match_explicit_and_automatic_parsing(name: str) -> None:
    raw = (_LAB / f"{name}.txt").read_bytes().decode()
    parser_id = f"lab-{name}"
    registry = load_parser_registry(_DEFINITIONS)
    explicit = record_parser(parser_id, registry)(raw).to_dict()
    detected = record_parser("auto", registry)(raw).to_dict()

    for event in (explicit, detected):
        _assert_expected(event, raw, parser_id)
    if name == "auth":
        assert explicit["validation_warnings"]
    else:
        assert explicit["validation_warnings"] == []


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("schema_version", 2),
        ("schema_version", True),
        ("parser_id", "auto"),
        ("detect", {"regex": ".*"}),
        ("detect", {"prefix": "", "contains": ["x"]}),
        ("detect", {"prefix": "marker", "contains": ["x"] * 9}),
        ("extract", {"kind": "delimited", "delimiter": "|", "fields": ["x", "x"]}),
        (
            "extract",
            {
                "kind": "delimited",
                "delimiter": "|",
                "fields": [f"x{i}" for i in range(MAX_FIELDS + 1)],
            },
        ),
        ("extract", {"kind": "key_value", "separator": "=", "assignment": "="}),
        (
            "mappings",
            [{"source": "client", "target": "source_ip", "type": "string"}],
        ),
        ("mappings", [{"source": "verdict", "target": "action", "type": "enum"}]),
        (
            "mappings",
            [
                {"source": "server", "target": "source_ip", "type": "ip"},
                {"source": "client", "target": "source_ip", "type": "ip"},
            ],
        ),
        (
            "mappings",
            [{"source": "not_declared", "target": "outcome", "type": "string"}],
        ),
        ("mappings", [{"source": "rule", "target": "event_id", "type": "string"}]),
        ("event", {"event_type": "firewall", "source_type": "synthetic_firewall"}),
        ("command", "echo must never execute"),
    ],
)
def test_definition_rejects_unsupported_or_ambiguous_input(
    tmp_path: Path, key: str, value: object
) -> None:
    source = _config()
    source[key] = value
    with pytest.raises(DefinitionError):
        load_definition(_save_config(tmp_path / "invalid.json", source))


@pytest.mark.parametrize(
    "payload",
    [
        b"{",
        b"\xff",
        b'{"schema_version": 1, "schema_version": 1}',
        b'{"schema_version": NaN}',
        b"[" * 1200,
        b" " * (MAX_DEFINITION_BYTES + 1),
    ],
)
def test_json_loader_rejects_malformed_or_oversized_definitions(
    tmp_path: Path, payload: bytes
) -> None:
    path = tmp_path / "broken.json"
    path.write_bytes(payload)
    with pytest.raises(DefinitionError):
        load_definition(path)


def test_json_loader_rejects_a_definition_symlink(tmp_path: Path) -> None:
    link = tmp_path / "linked.json"
    link.symlink_to(_definition("firewall"))

    with pytest.raises(DefinitionError):
        load_definition(link)


@pytest.mark.parametrize(
    "raw",
    [
        "wrong-prefix|2026-11-05T09:02:01Z|DENY|192.0.2.10",
        "SYN-FW|2026-11-05T09:02:01Z|DENY",
        "SYN-FW|2026-11-05T09:02:01Z|DENY|",
        "SYN-FW|2026-11-05T09:02:01Z|DENY|2001:db8::20",
        "SYN-FW|2026-11-05T09:02:01Z|UNKNOWN|192.0.2.10",
        "SYN-FW|2026-11-05T09:02:01Z|DENY|192.0.2.10\nexternal line",
        "SYN-FW|2026-11-05T09:02:01Z|DENY|192.0.2.10|\x00",
    ],
)
def test_explicit_parsing_rejects_malformed_or_unusable_records(raw: str) -> None:
    with pytest.raises(ParseError):
        _parser("firewall").parse(raw)


def test_invalid_optional_values_survive_without_becoming_normalized_fields() -> None:
    raw = "SYN-FW|unparseable|DENY|192.0.2.10|192.0.2.11|65536|rule|extra\r\n"
    event = _parser("firewall").parse(raw).to_dict()

    assert event["raw_log"] == raw
    assert event["destination_ip"] is None and event["destination_port"] is None
    assert event["normalized_timestamp"] is None
    assert event["unmapped_fields"]["server"] == ["192.0.2.11"]
    assert event["unmapped_fields"]["port"] == ["65536"]
    assert event["unmapped_tokens"] == ["extra"]
    assert event["validation_warnings"]


def test_missing_optional_fields_do_not_supply_meaning() -> None:
    raw = "SYN-FW||DENY|192.0.2.10"
    event = _parser("firewall").parse(raw).to_dict()

    assert event["original_timestamp"] is None and event["normalized_timestamp"] is None
    assert event["destination_ip"] is None and event["destination_port"] is None
    assert event["unmapped_fields"]["time"] == [""]


def test_key_value_duplicates_are_retained_and_never_choose_a_winner() -> None:
    parser = _parser("gateway")
    event = parser.parse("SYN-GATEWAY http=403 bytes=8 bytes=99 trace=ok").to_dict()

    assert "response_body_bytes" not in event
    assert event["unmapped_fields"]["bytes"] == ["8", "99"]
    assert event["unmapped_fields"]["trace"] == ["ok"]
    assert event["validation_warnings"]

    with pytest.raises(ParseError):
        parser.parse("SYN-GATEWAY http=403 http=200")


@pytest.mark.parametrize("value", ["403.0", "999", "4e2", "٤٠٣", "9" * 5000])
def test_wrong_or_unbounded_required_integer_is_rejected(value: str) -> None:
    with pytest.raises(ParseError) as caught:
        _parser("gateway").parse(f"SYN-GATEWAY http={value}")
    assert value not in str(caught.value)


def test_record_limits_and_literal_detection() -> None:
    parser = _parser("gateway")
    huge = "SYN-GATEWAY http=403 trace=" + "é" * (MAX_RECORD_BYTES // 2)
    assert not parser.detect(huge)
    with pytest.raises(ParseError):
        parser.parse(huge)
    with pytest.raises(ParseError):
        parser.parse("SYN-GATEWAY http=403" + " extra=x" * MAX_FIELDS)
    assert not parser.detect("SYN-GATEWAY trace=value")
    assert not parser.detect("junk SYN-GATEWAY http=403")


def test_detection_treats_pattern_metacharacters_as_literal_text(
    tmp_path: Path,
) -> None:
    config = _config("gateway")
    config["detect"]["contains"] = [".*"]
    parser = DeclarativeParser(
        load_definition(_save_config(tmp_path / "literal.json", config))
    )

    assert parser.detect("SYN-GATEWAY http=403 hint=.*")
    assert not parser.detect("SYN-GATEWAY http=403 hint=ordinary")


@pytest.mark.parametrize("parser_id", ["ufw", "ssh", "nginx"])
def test_registry_prevents_built_in_overrides(tmp_path: Path, parser_id: str) -> None:
    _save_config(tmp_path / "custom.json", {**_config(), "parser_id": parser_id})

    with pytest.raises(DefinitionError):
        load_parser_registry(tmp_path)


def test_registry_rejects_duplicate_custom_ids(tmp_path: Path) -> None:
    _save_config(tmp_path / "one.json", _config())
    _save_config(tmp_path / "two.json", {**_config(), "version": "1.1.0"})

    with pytest.raises(DefinitionError):
        load_parser_registry(tmp_path)


def test_auto_reports_custom_and_builtin_ambiguity(tmp_path: Path) -> None:
    config = _config("gateway")
    config["detect"] = {"prefix": "[UFW BLOCK] "}
    _save_config(tmp_path / "overlap.json", config)
    registry = load_parser_registry(tmp_path)
    raw = "[UFW BLOCK] SRC=192.0.2.10 http=403"

    with pytest.raises(ParseError, match="ambiguous format: lab-gateway, ufw"):
        record_parser("auto", registry)(raw)
    assert record_parser("ufw", registry)(raw).parser_id == "ufw"
    assert record_parser("lab-gateway", registry)(raw).parser_id == "lab-gateway"


def test_parser_cli_validate_test_and_list(tmp_path: Path) -> None:
    config = _definition("firewall")
    checked = _cli("parser", "validate", config)
    assert checked.returncode == 0, checked.stderr
    assert json.loads(checked.stdout)["valid"] is True
    assert json.loads(checked.stdout)["parser_id"] == "lab-firewall"

    broken = _save_config(tmp_path / "broken.json", {**_config(), "schema_version": 5})
    checked = _cli("parser", "validate", broken)
    assert checked.returncode == 2
    assert checked.stderr and not checked.stdout

    raw = (_LAB / "firewall.txt").read_bytes()
    path = tmp_path / "records.txt"
    path.write_bytes(raw + b"invalid synthetic sample\n")
    checked = _cli("parser", "test", config, path)
    assert checked.returncode == 1
    assert ":2:" in checked.stderr
    (event,) = _events(checked)
    _assert_expected(event, raw.decode(), "lab-firewall")
    assert set(tmp_path.iterdir()) == {path, broken}

    checked = _cli("parser", "list", "--parser-dir", _DEFINITIONS)
    assert checked.returncode == 0, checked.stderr
    available = {parser["parser_id"]: parser for parser in _events(checked)}
    assert set(available) == {
        "lab-firewall",
        "lab-gateway",
        "lab-auth",
        "ssh",
        "ufw",
        "nginx",
    }
    assert available["lab-firewall"]["origin"] == "custom"
    assert available["nginx"]["origin"] == "builtin"


def test_parser_cli_skips_one_overlong_physical_line_and_continues(
    tmp_path: Path,
) -> None:
    raw = (_LAB / "firewall.txt").read_bytes()
    path = tmp_path / "oversized.txt"
    path.write_bytes(raw + b"SYN-FW|" + b"x" * (MAX_RECORD_BYTES * 2) + b"\n" + raw)

    checked = _cli("parser", "test", _definition("firewall"), path)

    assert checked.returncode == 1
    assert ":2: record exceeds" in checked.stderr
    assert len(checked.stderr.splitlines()) == 1
    assert [event["raw_log"] for event in _events(checked)] == [raw.decode()] * 2


def test_configured_cli_retains_legacy_rows_and_verifies_new_rows(
    tmp_path: Path,
) -> None:
    database = tmp_path / "events.sqlite"
    initial = _cli(
        "parse", _SAMPLES / "mixed.log", "--parser", "auto", "--db", database
    )
    assert initial.returncode == 1 and len(_events(initial)) == 4
    old = {
        event["event_id"]: load_event_with_digest(database, event["event_id"])
        for event in _events(initial)
    }
    configured = _cli(
        "parse",
        _LAB / "gateway.txt",
        "--parser",
        "lab-gateway",
        "--parser-dir",
        _DEFINITIONS,
        "--db",
        database,
    )
    assert configured.returncode == 0, configured.stderr
    (event,) = _events(configured)
    _assert_expected(event, (_LAB / "gateway.txt").read_text(), "lab-gateway")

    without_definitions = _cli("parse", _LAB / "gateway.txt", "--parser", "auto")
    assert without_definitions.returncode == 1 and not without_definitions.stdout

    found = _cli("search", "--db", database, "--parser", "lab-gateway")
    assert found.returncode == 0 and _events(found) == [event]
    result = _cli("verify", event["event_id"], "--db", database)
    assert result.returncode == 0, result.stderr
    for event_id, serialized in old.items():
        assert load_event_with_digest(database, event_id) == serialized
        assert verify_event(database, event_id) == "verified"


@pytest.mark.parametrize("transport", ["udp", "tcp"])
def test_configured_parser_is_loaded_by_loopback_collectors(
    tmp_path: Path, transport: str
) -> None:
    database = tmp_path / "collector.sqlite"
    raw = (_LAB / "firewall.txt").read_bytes()
    with subprocess.Popen(
        [
            sys.executable,
            "-m",
            "logbridge",
            "collect",
            "--transport",
            transport,
            "--parser",
            "auto" if transport == "udp" else "lab-firewall",
            "--parser-dir",
            _DEFINITIONS,
            "--port",
            "0",
            "--db",
            database,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            assert process.stderr is not None
            assert select([process.stderr], [], [], _WAIT)[0], "collector did not start"
            startup = process.stderr.readline()
            received = re.fullmatch(
                rf"logbridge: collecting {transport} on 127\.0\.0\.1:(\d+)\n",
                startup,
            )
            assert received, startup
            address = ("127.0.0.1", int(received[1]))
            if transport == "udp":
                with socket.socket(type=socket.SOCK_DGRAM) as client:
                    client.sendto(raw, address)
            else:
                with socket.create_connection(address, timeout=_WAIT) as client:
                    client.sendall(f"{len(raw)} ".encode() + raw)

            deadline = monotonic() + _WAIT
            while True:
                result = _cli("search", "--db", database, "--parser", "lab-firewall")
                assert result.returncode == 0, result.stderr
                if events := _events(result):
                    break
                assert monotonic() < deadline, "collector did not persist the event"
                sleep(0.025)

            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=_WAIT)
            assert process.returncode == 0 and not stdout
            assert "accepted=1 rejected=0 dropped=0" in stderr
        finally:
            if process.poll() is None:
                process.kill()

    (event,) = events
    _assert_expected(event, raw.decode(), "lab-firewall")
    event_id = event["event_id"]
    assert verify_event(database, event_id) == "verified"
    assert json.loads(load_event(database, event_id)) == event
    load_provenance = load_udp_provenance if transport == "udp" else load_tcp_provenance
    provenance = load_provenance(database, event_id)
    assert provenance is not None and provenance.payload == raw
