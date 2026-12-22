"""OpenSSH authentication parsing with synthetic log records."""

from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

import pytest

from logbridge.parsers import ParseError
from logbridge.parsers.registry import UnrecognizedFormat, record_parser
from logbridge.parsers.ssh import SshParser

SAMPLE = Path(__file__).resolve().parents[1] / "datasets" / "samples" / "ssh.log"
PREFIX = "Dec  5 10:35:00 gateway.example sshd[1025]: "
ATTEMPT = "Failed password for bob from 198.51.100.20 port 49152 ssh2"


def test_synthetic_sample_maps_password_and_publickey_outcomes() -> None:
    logs = SAMPLE.read_bytes().decode().splitlines(keepends=True)
    events = [SshParser().parse(line) for line in logs]
    assert [event.raw_log for event in events] == logs
    assert [(event.username, event.auth_method, event.outcome) for event in events] == [
        ("alice", "publickey", "success"),
        ("bob", "password", "failure"),
        ("guest", "password", "failure"),
        ("carol", "password", "success"),
        ("dave", "publickey", "failure"),
    ]
    assert [event.source_port for event in events] == [
        51234,
        49152,
        53000,
        50123,
        50234,
    ]
    assert all(event.destination_port is None for event in events)

    accepted, failed, invalid_user, *_ = events
    assert accepted.category == "authentication"
    assert accepted.event_type == "login"
    assert accepted.source_type == "openssh"
    assert accepted.parser_id == "ssh"
    assert accepted.parser_version == "0.1.2"
    assert accepted.source_ip == ip_address("192.0.2.10")
    assert accepted.normalized_timestamp == datetime(
        2026, 12, 5, 10, 34, 56, tzinfo=UTC
    )
    assert accepted.unmapped_fields["public_key_description"][0].startswith("ED25519 ")
    assert accepted.validation_warnings == ()
    assert "invalid_user" not in accepted.to_dict()

    assert failed.source_ip == ip_address("198.51.100.20")
    assert failed.original_timestamp == "Dec  5 10:35:00"
    assert failed.normalized_timestamp is None
    assert "no year or time zone" in failed.validation_warnings[0]
    assert invalid_user.source_ip == ip_address("2001:db8::10")
    assert invalid_user.to_dict()["invalid_user"] is True


def test_failed_key_description_and_raw_line_endings() -> None:
    description = "RSA SHA256:synthetic-key-description"
    raw = (
        "  sshd: Failed publickey for invalid user guest from 2001:db8:0::10 "
        f"port 53000 ssh2: {description}\r\n"
    )
    parser = SshParser()
    assert parser.detect(raw)
    extracted = parser.extract(raw)
    assert extracted.address == "2001:db8:0::10"
    assert extracted.port == "53000"

    event = parser.normalize(raw, extracted)
    assert event.raw_log == raw
    assert event.source_ip == ip_address("2001:db8::10")
    assert event.unmapped_fields == {"public_key_description": (description,)}
    assert event.username == "guest"
    assert event.invalid_user is True
    assert event.normalized_timestamp is None
    assert event.validation_warnings == ()


@pytest.mark.parametrize("tag", ["sshd", "sshd-session"])
@pytest.mark.parametrize(
    ("status", "outcome"), [("Accepted", "success"), ("Failed", "failure")]
)
def test_auto_detects_tagged_openssh_syslog_attempt(
    tag: str, status: str, outcome: str
) -> None:
    description = "ED25519 SHA256:synthetic-key-description"
    raw = (
        f"<38>Dec  8 19:26:39 {tag}[14]: {status} publickey for alice "
        f"from 192.0.2.10 port 54516 ssh2: {description}"
    )
    event = record_parser("auto")(raw)
    assert event.parser_id == "ssh"
    assert event.raw_log == raw
    assert event.username == "alice"
    assert event.auth_method == "publickey"
    assert event.outcome == outcome
    assert event.source_ip == ip_address("192.0.2.10")
    assert event.source_port == 54516
    assert event.original_timestamp == "Dec  8 19:26:39"
    assert event.normalized_timestamp is None
    assert event.unmapped_fields == {"public_key_description": (description,)}


@pytest.mark.parametrize(
    ("address", "port", "field", "value"),
    [
        ("999.0.2.10", "51234", "source_ip", "999.0.2.10"),
        ("2001:db8:::10", "51234", "source_ip", "2001:db8:::10"),
        ("192.0.2.10", "65536", "source_port", "65536"),
        ("192.0.2.10", "-80", "source_port", "-80"),
        ("192.0.2.10", "oops", "source_port", "oops"),
    ],
)
def test_invalid_client_fields_are_recoverable(
    address: str, port: str, field: str, value: str
) -> None:
    raw = f"sshd: Accepted password for alice from {address} port {port} ssh2"
    event = SshParser().parse(raw)

    assert event.raw_log == raw
    assert event.outcome == "success"
    assert getattr(event, field) is None
    assert event.unmapped_fields == {field: (value,)}
    assert event.validation_warnings == (
        f"Invalid or unsupported {field} value was left unmapped.",
    )
    assert event.destination_port is None
    if field == "source_ip":
        assert event.source_port == 51234
    else:
        assert event.source_ip == ip_address("192.0.2.10")


def test_syslog_timestamp_without_offset_is_ambiguous() -> None:
    timestamp = "2026-12-05T10:35:00"
    event = SshParser().parse(f"{timestamp} gateway.example sshd[1025]: {ATTEMPT}")

    assert event.original_timestamp == timestamp
    assert event.normalized_timestamp is None
    assert event.validation_warnings == ("Original timestamp has no time zone.",)


@pytest.mark.parametrize(
    "raw",
    [
        ATTEMPT,
        f"Dec  5 10:35:00 gateway.example auth-helper[1025]: {ATTEMPT}",
        f"Dec  5 10:35:00 gateway.example mailer: sshd[1025]: {ATTEMPT}",
        f"Dec  5 10:35:00 gateway.example sshd-helper[1025]: {ATTEMPT}",
        f"Dec  5 10:35:00 gateway.example sshd-session-helper[1025]: {ATTEMPT}",
        f"Dec  5 10:35:00 gateway.example sshd-auth[1025]: {ATTEMPT}",
        f"Dec  5 10:35:00 gateway.example sshd[1025]: audited message: {ATTEMPT}",
        "<38>Dec  8 19:26:39 sshd-session[14]: Postponed publickey for alice "
        "from 192.0.2.10 port 54516 ssh2 [preauth]",
        PREFIX + "Invalid user guest from 2001:db8::10 port 53000",
        PREFIX
        + "Accepted keyboard-interactive for alice from 192.0.2.10 port 51234 ssh2",
        PREFIX + "Failed password for bob from 198.51.100.20 ssh2",
        PREFIX + ATTEMPT + " arbitrary suffix",
        PREFIX + ATTEMPT + "\n" + PREFIX + ATTEMPT,
    ],
)
def test_unrelated_and_unsupported_records_are_rejected(raw: str) -> None:
    parser = SshParser()
    assert not parser.detect(raw)
    with pytest.raises(ParseError):
        parser.parse(raw)


@pytest.mark.parametrize("gap", ["  ", "\t", " \t "])
def test_horizontal_separators_preserve_attempt_and_key_description(gap: str) -> None:
    description = "ED25519  SHA256:synthetic\tcomment"
    fields = "Accepted publickey for alice from 2001:db8::1 port 51234 ssh2:"
    raw = PREFIX + gap.join(fields.split()) + gap + description + "\r\n"
    event = record_parser("auto")(raw)
    assert event.raw_log == raw
    assert (event.username, event.auth_method, event.outcome) == (
        "alice",
        "publickey",
        "success",
    )
    assert event.source_ip == ip_address("2001:db8::1")
    assert event.source_port == 51234
    assert event.unmapped_fields == {"public_key_description": (description,)}


@pytest.mark.parametrize("marker", ["invalid user  ", "invalid\tuser \t"])
def test_invalid_user_with_horizontal_padding(marker: str) -> None:
    raw = PREFIX + ATTEMPT.replace("bob", marker + "guest") + "\n"
    for mode in ("ssh", "auto"):
        event = record_parser(mode)(raw)
        assert event.raw_log == raw
        assert (event.invalid_user, event.username, event.outcome) == (
            True,
            "guest",
            "failure",
        )
        assert event.source_ip == ip_address("198.51.100.20")
        assert event.source_port == 49152
        assert event.destination_port is None


@pytest.mark.parametrize("gap", ["", "\v", "\f", "\r", "\n", "\u00a0"])
def test_missing_or_non_horizontal_separator_is_rejected(gap: str) -> None:
    with pytest.raises(ParseError):
        SshParser().parse(PREFIX + ATTEMPT.replace("bob from", f"bob{gap}from"))


@pytest.mark.parametrize(
    "message",
    [
        "Failed\tpassword  for invalid  user  from 192.0.2.1 port 22 ssh2",
        "Accepted  publickey\tfor alice from 192.0.2.1 port\tssh2",
        ATTEMPT + ":\tunexpected",
        ATTEMPT.replace("password", "publickey") + ":  \t",
    ],
)
def test_malformed_attempt_stays_out_of_unknown_discovery(message: str) -> None:
    raw = PREFIX + message
    assert not SshParser().detect(raw)
    with pytest.raises(ParseError) as error:
        record_parser("auto")(raw)
    assert not isinstance(error.value, UnrecognizedFormat)
