"""Tests of the versioned unknown-record fingerprint."""

from pathlib import Path

import pytest

from logbridge.fingerprint import FINGERPRINT_VERSION, structural_fingerprint

_FIREWALL_SAMPLE = (
    Path(__file__).resolve().parents[1]
    / "datasets"
    / "samples"
    / "declarative"
    / "firewall.txt"
)


def test_existing_firewall_fixture_has_stable_fingerprint() -> None:
    assert FINGERPRINT_VERSION == 1
    assert structural_fingerprint(_FIREWALL_SAMPLE.read_text(encoding="utf-8")) == (
        "d189da8104bf3995a7dbe8beb2e0d1c90a9084317cdb6d2d403fb18a1fbc38cc"
    )


def test_firewall_groups_changing_values_and_ip_families() -> None:
    original = _FIREWALL_SAMPLE.read_text(encoding="utf-8")
    variant = "SYN-FW|2027-02-14T14:10:11.123456Z|PERMIT|2001:db8::1|203.0.113.5|22|lab"

    assert structural_fingerprint(original) == structural_fingerprint(variant)
    assert structural_fingerprint(variant + "\r\n") == structural_fingerprint(variant)


def test_key_value_records_group_across_numbers_text_and_quoted_values() -> None:
    first = 'SIMULATED route=/one?a=b bytes=15 ratio=-2.56e-10  label="sample, one"'
    second = r'SIMULATED route=/other bytes=0 ratio=+.5 label="sample \"two\""'

    assert structural_fingerprint(first) == structural_fingerprint(second)


@pytest.mark.parametrize(
    "timestamp",
    [
        "2027-12-31T12:14:59Z",
        "2027-12-31 12:14:59.4-05:30",
        "2027-12-31T12:14:59",
        "Feb  2 09:12:01",
        "[05/Dec/2026:16:04:56 +0530]",
    ],
)
def test_recognizes_timestamp_shapes(timestamp: str) -> None:
    record = f"stamp={timestamp} peer=2001:db8::1"

    assert structural_fingerprint(record) == structural_fingerprint(
        "stamp=2026-12-15T01:43:59+0100 peer=192.0.2.5"
    )


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("peer=192.0.2.1 action=allow", "host=192.0.2.1 action=allow"),
        ("peer=192.0.2.1 action=allow", "action=allow peer=192.0.2.1"),
        ("peer=192.0.2.1 action=allow", "peer=station action=allow"),
        ("peer=192.0.2.1 action=allow", "PEER=192.0.2.1 action=allow"),
        ("firewall|allow|443", "firewall,allow,443"),
        ("firewall|allow|443", "firewall|443|allow"),
        ("firewall|allow|443", "firewall|allow|443|"),
        ("firewall||443", "firewall|443"),
        ("bytes=10", "bytes="),
        ("label='sample;one'", 'label="sample;one"'),
        ('label="sample;one', 'label="sample;one"'),
        ("firewall\tallow\t443", "firewall allow 443"),
    ],
)
def test_distinguishes_different_structures(first: str, second: str) -> None:
    assert structural_fingerprint(first) != structural_fingerprint(second)


def test_fingerprint_enforces_byte_limit() -> None:
    at_limit = "é" * 32768
    assert len(structural_fingerprint(at_limit)) == 64
    with pytest.raises(ValueError, match="byte limit"):
        structural_fingerprint(at_limit + "a")
    with pytest.raises(ValueError, match="byte limit"):
        structural_fingerprint("a" * 65537)


def test_many_delimiters_and_large_numbers_are_bounded_by_record_size() -> None:
    assert len(structural_fingerprint("|" * 65536)) == 64
    assert structural_fingerprint("9" * 65536) == structural_fingerprint("1")


def test_stage_two_key_value_and_quoted_timestamp_fingerprints_are_preserved() -> None:
    samples = _FIREWALL_SAMPLE.parent.parent
    records = (samples / "unknown.txt").read_text(encoding="utf-8").splitlines()
    assert [structural_fingerprint(record) for record in records[:2]] == [
        "70ce7a9b0ea573703a74958ab519b72c2840c68842f437c050acc53ab054d78c"
    ] * 2
    gateway = (_FIREWALL_SAMPLE.parent / "gateway.txt").read_text(encoding="utf-8")
    assert structural_fingerprint(gateway) == (
        "895a6232ce43a734496f9cdcef13b154f4da8ead4aaee63eb7477e81688b05db"
    )
