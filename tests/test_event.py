"""Validation and JSON serialization for standardized events."""

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from ipaddress import ip_address
from uuid import UUID

import pytest

from logbridge.event import Event


@pytest.fixture
def event() -> Event:
    return Event(
        raw_log="  [UFW ALLOW] IN=eth0\r\n",
        category="network",
        event_type="firewall",
        source_type="linux_ufw",
        parser_id="ufw",
        parser_version="0.1.0",
    )


def test_event_defaults_are_unique_and_utc(event: Event) -> None:
    other = Event(
        raw_log=event.raw_log,
        category=event.category,
        event_type=event.event_type,
        source_type=event.source_type,
        parser_id=event.parser_id,
        parser_version=event.parser_version,
    )

    assert isinstance(event.event_id, UUID)
    assert event.event_id != other.event_id
    assert event.processed_at.tzinfo is UTC
    assert event.original_timestamp is None
    assert event.normalized_timestamp is None
    assert event.outcome is None


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("event_id", "not-a-uuid"),
        ("raw_log", " \t\r\n"),
        ("category", ""),
        ("event_type", ""),
        ("source_type", ""),
        ("parser_id", ""),
        ("parser_version", ""),
        ("source_ip", "192.0.2.1"),
        ("destination_ip", "not-an-ip"),
        ("source_port", -1),
        ("source_port", True),
        ("destination_port", 65536),
        ("destination_port", 80.0),
        ("processed_at", datetime(2026, 2, 10)),
        ("processed_at", datetime.min.replace(tzinfo=timezone(timedelta(hours=1)))),
        ("original_timestamp", ""),
        ("original_timestamp", 2026),
        ("normalized_timestamp", datetime(2026, 2, 10)),
        ("normalized_timestamp", datetime(2026, 2, 10, tzinfo=UTC)),
    ],
)
def test_invalid_values_are_rejected(event: Event, field: str, invalid: object) -> None:
    with pytest.raises(ValueError, match=field):
        replace(event, **{field: invalid})


def test_json_preserves_raw_text_and_provenance(event: Event) -> None:
    local_zone = timezone(timedelta(hours=5, minutes=30))
    event = replace(
        event,
        original_timestamp="2026-02-10T08:12:30+05:30",
        normalized_timestamp=datetime(2026, 2, 10, 8, 12, 30, tzinfo=local_zone),
        source_ip=ip_address("2001:db8:0::1"),
        destination_ip=ip_address("2001:db8::2"),
        source_port=0,
        destination_port=65535,
        action="allow",
        outcome="example_observed_outcome",
        unmapped_fields={"FLAG": (None,), "REPEAT": ("10", "20")},
        unmapped_tokens=("raw token",),
        validation_warnings=("Example warning.",),
    )

    decoded = json.loads(json.dumps(event.to_dict()))
    assert decoded["event_id"] == str(event.event_id)
    assert decoded["raw_log"] == "  [UFW ALLOW] IN=eth0\r\n"
    assert decoded["original_timestamp"] == "2026-02-10T08:12:30+05:30"
    assert decoded["normalized_timestamp"] == "2026-02-10T02:42:30+00:00"
    assert decoded["processed_at"] == event.processed_at.isoformat()
    assert decoded["source_ip"] == "2001:db8::1"
    assert decoded["destination_ip"] == "2001:db8::2"
    assert decoded["source_port"] == 0
    assert decoded["destination_port"] == 65535
    assert decoded["parser_id"] == "ufw"
    assert decoded["parser_version"] == "0.1.0"
    assert decoded["action"] == "allow"
    assert decoded["outcome"] == "example_observed_outcome"
    assert decoded["unmapped_fields"] == {"FLAG": [None], "REPEAT": ["10", "20"]}
    assert decoded["unmapped_tokens"] == ["raw token"]
    assert decoded["validation_warnings"] == ["Example warning."]


def test_unmapped_fields_are_snapshotted(event: Event) -> None:
    source_fields = {"LEN": ("60",)}
    event = replace(event, unmapped_fields=source_fields)
    source_fields["LEN"] = ("99",)
    serialized_fields = event.to_dict()["unmapped_fields"]
    assert isinstance(serialized_fields, dict)
    serialized_fields["LEN"].append("101")

    assert event.unmapped_fields == {"LEN": ("60",)}


def test_absent_authentication_fields_do_not_change_firewall_json(event: Event) -> None:
    data = replace(event, action="block").to_dict()
    assert data["action"] == "block"
    assert not {"username", "auth_method", "invalid_user"}.intersection(data)


def test_normalized_timestamp_must_have_a_zone(event: Event) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        replace(
            event,
            original_timestamp="2026-02-10T08:12:30",
            normalized_timestamp=datetime(2026, 2, 10, 8, 12, 30),
        )
