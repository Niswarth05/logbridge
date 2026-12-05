"""Combined Nginx parsing with synthetic access records."""

from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

import pytest

from logbridge.parsers import ParseError
from logbridge.parsers.nginx import NginxParser

SAMPLE = Path(__file__).resolve().parents[1] / "datasets" / "samples" / "nginx.log"
ACCEPTANCE = (
    "192.0.2.25 - - [05/Dec/2026:16:04:56 +0530] "
    '"GET /login?next=%2Fdashboard HTTP/1.1" 403 0 "-" "LogBridge Test/1.0"\n'
)


def test_acceptance_fixture() -> None:
    raw = SAMPLE.read_text(encoding="utf-8").splitlines(keepends=True)[0]
    assert raw == ACCEPTANCE

    parser = NginxParser()
    assert parser.detect(raw)
    event = parser.parse(raw)
    assert event.raw_log == raw
    assert event.category == "network"
    assert event.event_type == "http_activity"
    assert event.source_type == "nginx_access"
    assert event.parser_id == "nginx"
    assert event.parser_version == "0.1.0"
    assert event.source_ip == ip_address("192.0.2.25")
    assert event.http_method == "GET"
    assert event.request_target == "/login?next=%2Fdashboard"
    assert event.http_version == "1.1"
    assert event.http_status == 403
    assert event.response_body_bytes == 0
    assert event.original_timestamp == "05/Dec/2026:16:04:56 +0530"
    assert event.normalized_timestamp == datetime(2026, 12, 5, 10, 34, 56, tzinfo=UTC)
    assert event.user_agent == "LogBridge Test/1.0"
    assert event.username is None and event.referer is None
    assert event.source_port is None and event.destination_port is None
    assert event.outcome is None and event.auth_method is None
    assert not event.validation_warnings and not event.unmapped_fields

    data = event.to_dict()
    assert data["response_body_bytes"] == 0
    assert "username" not in data and "referer" not in data


def test_ipv6_success_with_response_bytes_and_remote_user() -> None:
    raw = SAMPLE.read_text(encoding="utf-8").splitlines(keepends=True)[1]
    event = NginxParser().parse(raw)

    assert event.source_ip == ip_address("2001:db8::25")
    assert event.http_version == "2.0"
    assert event.http_status == 200
    assert event.response_body_bytes == 1536
    assert event.username == "alice"
    assert event.referer == "https://app.example/login"
    assert event.outcome is None
    assert event.validation_warnings == ()


def test_missing_request_leaves_http_request_fields_unset() -> None:
    raw = SAMPLE.read_text(encoding="utf-8").splitlines(keepends=True)[2]
    event = NginxParser().parse(raw)

    assert event.http_method is None
    assert event.request_target is None
    assert event.http_version is None
    assert event.user_agent is None
    assert event.http_status == 400
    assert event.response_body_bytes == 0
    assert event.validation_warnings == ()


def test_preserves_nginx_default_escapes() -> None:
    raw = SAMPLE.read_text(encoding="utf-8").splitlines(keepends=True)[3]
    event = NginxParser().parse(raw)

    assert event.raw_log == raw
    assert event.user_agent == r"LogBridge \x22quoted\x22 Agent\x5C1"


def test_preserves_backslash_escaped_quotes_and_backslashes() -> None:
    user_agent = r"LogBridge \"quoted\" \\"
    raw = ACCEPTANCE.replace("LogBridge Test/1.0", user_agent).replace("\n", "\r\n")
    parser = NginxParser()
    extracted = parser.extract(raw)
    assert extracted.user_agent == user_agent

    event = parser.normalize(raw, extracted)
    assert event.user_agent == user_agent
    assert event.raw_log == raw


def test_invalid_fields_are_preserved_and_warned_about() -> None:
    raw = (
        "999.0.2.25 - - [31/Nov/2026:16:04:56 +0530] "
        '"GET /login" 999 -3 "-" "LogBridge Test/1.0"\n'
    )
    event = NginxParser().parse(raw)

    assert event.raw_log == raw
    assert event.original_timestamp == "31/Nov/2026:16:04:56 +0530"
    assert event.normalized_timestamp is None
    assert event.source_ip is None
    assert event.http_method is None
    assert event.http_status is None
    assert event.response_body_bytes is None
    assert event.user_agent == "LogBridge Test/1.0"
    assert event.unmapped_fields == {
        "source_ip": ("999.0.2.25",),
        "request": ("GET /login",),
        "http_status": ("999",),
        "response_body_bytes": ("-3",),
    }
    assert event.validation_warnings == (
        "Invalid original timestamp.",
        "Invalid or unsupported source_ip value was left unmapped.",
        "Invalid or unsupported request value was left unmapped.",
        "Invalid or unsupported http_status value was left unmapped.",
        "Invalid or unsupported response_body_bytes value was left unmapped.",
    )


@pytest.mark.parametrize(
    ("suffix", "warning"),
    [
        ("", "Original timestamp has no time zone."),
        (" +0560", "Invalid timestamp offset."),
    ],
)
def test_missing_or_invalid_local_offset_does_not_normalize(
    suffix: str, warning: str
) -> None:
    raw = ACCEPTANCE.replace(" +0530", suffix)
    event = NginxParser().parse(raw)

    assert event.original_timestamp == f"05/Dec/2026:16:04:56{suffix}"
    assert event.normalized_timestamp is None
    assert event.validation_warnings == (warning,)


@pytest.mark.parametrize(
    "raw",
    [
        "[UFW BLOCK] SRC=192.0.2.25",
        ACCEPTANCE.replace(' "LogBridge Test/1.0"', ""),
        ACCEPTANCE.removesuffix('"\n'),
        ACCEPTANCE + ACCEPTANCE,
    ],
)
def test_wrong_format_and_incomplete_records_are_rejected(raw: str) -> None:
    parser = NginxParser()
    assert not parser.detect(raw)
    with pytest.raises(ParseError):
        parser.parse(raw)
