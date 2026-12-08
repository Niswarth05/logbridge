"""UFW parsing with synthetic packet records and damaged input."""

from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

import pytest

from logbridge.parsers import ParseError
from logbridge.parsers.ufw import UfwParser

SAMPLES = Path(__file__).resolve().parents[1] / "datasets" / "samples"


def test_synthetic_sample_events() -> None:
    logs = (SAMPLES / "ufw.log").read_text(encoding="utf-8").splitlines(keepends=True)
    parser = UfwParser()
    tcp, udp, icmp, icmpv6, incomplete = [parser.parse(line) for line in logs]

    assert [event.raw_log for event in (tcp, udp, icmp, icmpv6, incomplete)] == logs
    assert tcp.category == "network"
    assert tcp.event_type == "firewall"
    assert tcp.source_type == "linux_ufw"
    assert tcp.parser_id == parser.parser_id == "ufw"
    assert tcp.parser_version == parser.version == "0.1.0"
    assert tcp.action == "block"
    assert tcp.outcome is None
    assert tcp.original_timestamp == "2026-02-10T08:12:30+05:30"
    assert tcp.normalized_timestamp == datetime(2026, 2, 10, 2, 42, 30, tzinfo=UTC)
    assert tcp.source_ip == ip_address("192.0.2.10")
    assert tcp.destination_ip == ip_address("198.51.100.20")
    assert tcp.network_protocol == "TCP"
    assert (tcp.source_port, tcp.destination_port) == (51514, 22)
    assert (tcp.input_interface, tcp.output_interface) == ("eth0", "")
    assert tcp.unmapped_fields == {"LEN": ("60",), "SYN": (None,)}
    assert tcp.validation_warnings == ()

    assert udp.action == "allow"
    assert udp.source_ip == ip_address("2001:db8::10")
    assert udp.destination_ip == ip_address("2001:db8::53")
    assert udp.network_protocol == "UDP"
    assert (udp.source_port, udp.destination_port) == (53000, 53)
    assert (udp.input_interface, udp.output_interface) == ("", "eth0")
    assert udp.unmapped_fields == {"LEN": ("70", "30")}
    assert udp.normalized_timestamp == datetime(2026, 2, 10, 2, 42, 31, tzinfo=UTC)

    assert icmp.network_protocol == "ICMP"
    assert (icmp.source_port, icmp.destination_port) == (None, None)
    assert icmp.unmapped_fields == {"TYPE": ("8",), "CODE": ("0",)}
    assert icmp.original_timestamp == "Feb 10 08:12:32"
    assert icmp.normalized_timestamp is None
    assert "no year or time zone" in icmp.validation_warnings[0]

    assert icmpv6.network_protocol == "ICMPV6"
    assert icmpv6.source_port is None and icmpv6.destination_port is None
    assert icmpv6.original_timestamp == "[  15.250000]"
    assert icmpv6.normalized_timestamp is None
    assert "relative kernel time" in icmpv6.validation_warnings[0]

    assert incomplete.destination_ip is None
    assert incomplete.output_interface is None
    assert incomplete.network_protocol is None
    assert incomplete.original_timestamp is None
    assert incomplete.normalized_timestamp is None
    assert incomplete.validation_warnings == ()


def test_synthetic_malformed_sample() -> None:
    contents = (SAMPLES / "ufw-malformed.log").read_text(encoding="utf-8")
    logs = contents.splitlines(keepends=True)
    parser = UfwParser()
    with pytest.raises(ParseError, match="marker"):
        parser.parse(logs[0])
    with pytest.raises(ParseError, match="no packet key-value fields"):
        parser.parse(logs[1])

    event = parser.parse(logs[2])
    assert event.source_ip is None and event.source_port is None
    assert event.destination_ip == ip_address("198.51.100.20")
    assert event.destination_port == 443
    assert event.unmapped_fields == {"SRC": ("999.0.2.1",), "SPT": ("65536",)}
    assert len(event.validation_warnings) == 2


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "[UFW AUDIT] IN=eth0",
        "[UFW BLOCK IN=eth0",
        "[UFW LIMIT BLOCK] [UFW BLOCK] IN=eth0",
    ],
)
def test_unsupported_records_fail_detection_and_parsing(raw: str) -> None:
    parser = UfwParser()
    assert not parser.detect(raw)
    with pytest.raises(ParseError, match="marker"):
        parser.parse(raw)


def test_extract_keeps_source_values_before_normalization() -> None:
    raw = "  [UFW ALLOW] SRC=2001:0db8::10 DPT=00080  \r\n"
    parser = UfwParser()
    assert parser.detect(raw)
    extracted = parser.extract(raw)
    assert extracted.fields == {"SRC": ["2001:0db8::10"], "DPT": ["00080"]}

    event = parser.normalize(raw, extracted)
    assert event.raw_log == raw
    assert event.source_ip == ip_address("2001:db8::10")
    assert event.destination_port == 80


@pytest.mark.parametrize(
    "prefix",
    [
        "",
        "[  15.250000] ",
        "kernel: ",
        "Feb 10 08:12:32 synthetic-fw kernel: [  15.250000] ",
        "2026-02-10T02:42:31Z synthetic-fw kernel: ",
        "<4>1 2026-02-10T02:42:31Z synthetic-fw kernel - - - ",
    ],
)
def test_detect_recognizes_kernel_message_prefixes(prefix: str) -> None:
    assert UfwParser().detect(f"{prefix}[UFW BLOCK] IN=eth0")


def test_detect_ignores_a_marker_inside_an_unrelated_message() -> None:
    raw = 'Feb 10 08:12:32 synthetic-fw audit: example "[UFW BLOCK] IN=eth0"'
    assert not UfwParser().detect(raw)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("SRC", "999.0.2.1"),
        ("DST", "2001:db8:::f"),
        ("SRC", ""),
        ("SPT", "-1"),
        ("SPT", "3.5"),
        ("DPT", "65536"),
        ("DPT", "８０"),
        ("DPT", "9" * 5000),
        ("PROTO", "GRE"),
    ],
    ids=[
        "ipv4",
        "ipv6",
        "empty-ip",
        "negative-port",
        "fractional-port",
        "too-large-port",
        "non-ascii-port",
        "long-port",
        "unsupported-protocol",
    ],
)
def test_invalid_or_unsupported_fields_are_preserved(key: str, value: str) -> None:
    event = UfwParser().parse(f"[UFW BLOCK] {key}={value}")

    assert event.unmapped_fields == {key: (value,)}
    assert event.validation_warnings == (
        f"Invalid or unsupported {key} value was left unmapped.",
    )
    assert event.network_protocol is None
    assert event.source_ip is None and event.destination_ip is None
    assert event.source_port is None and event.destination_port is None


def test_duplicate_and_malformed_fields_keep_all_evidence() -> None:
    raw = (
        "[UFW BLOCK] SRC=192.0.2.1 SRC=192.0.2.2 LABEL=a=b CUSTOM= CUSTOM=x ACK =broken"
    )
    event = UfwParser().parse(raw)

    assert event.source_ip is None
    assert event.unmapped_fields == {
        "SRC": ("192.0.2.1", "192.0.2.2"),
        "LABEL": ("a=b",),
        "CUSTOM": ("", "x"),
        "ACK": (None,),
    }
    assert event.unmapped_tokens == ("=broken",)
    assert len(event.validation_warnings) == 2
    assert event.raw_log == raw


@pytest.mark.parametrize("annotation", ["", "INCOMPLETE [0 bytes] "])
def test_embedded_icmp_packet_does_not_replace_outer_fields(annotation: str) -> None:
    embedded = (
        f"[ SRC=192.0.2.1 {annotation}DST=203.0.113.20 PROTO=UDP SPT=51111 DPT=53 ]"
    )
    event = UfwParser().parse(
        "[UFW BLOCK] SRC=203.0.113.20 DST=192.0.2.1 PROTO=ICMP TYPE=3 "
        f"{embedded} MARK=0x1"
    )

    assert event.source_ip == ip_address("203.0.113.20")
    assert event.destination_ip == ip_address("192.0.2.1")
    assert event.network_protocol == "ICMP"
    assert event.source_port is None and event.destination_port is None
    assert event.unmapped_fields == {"TYPE": ("3",), "MARK": ("0x1",)}
    assert event.unmapped_tokens == (embedded,)
    assert len(event.validation_warnings) == 1


def test_adjacent_packet_annotations_preserve_boundaries() -> None:
    annotations = "[inner [SRC=203.0.113.10]][detail]" * 128
    raw = f"[UFW BLOCK] {annotations}SRC=192.0.2.10 NOTE=adjacent[bracket]"
    event = UfwParser().parse(raw)
    assert str(event.source_ip) == "192.0.2.10"
    assert event.unmapped_tokens == ("[inner [SRC=203.0.113.10]]", "[detail]") * 128
    assert event.unmapped_fields["NOTE"] == ("adjacent[bracket]",)
    assert event.raw_log == raw


def test_multiple_log_records_are_rejected() -> None:
    with pytest.raises(ParseError, match="single log record"):
        UfwParser().parse("[UFW BLOCK] IN=eth0\n[UFW ALLOW] IN=eth1\n")


@pytest.mark.parametrize(
    ("original", "warning"),
    [
        ("Feb  3 00:04:11", "no year or time zone"),
        ("2026-02-10 08:12:30", "no time zone"),
        ("2026-02-10T08:12:30+00:60", "Invalid timestamp offset"),
        ("2026-02-30T08:12:30Z", "Invalid original timestamp"),
        ("0001-01-01T00:00:00+01:00", "Invalid original timestamp"),
    ],
)
def test_ambiguous_and_invalid_timestamps(original: str, warning: str) -> None:
    event = UfwParser().parse(f"{original} synthetic-fw kernel: [UFW BLOCK] IN=eth0")

    assert event.original_timestamp == original
    assert event.normalized_timestamp is None
    assert warning in event.validation_warnings[0]


def test_timestamp_with_syslog_header_and_nanoseconds() -> None:
    original = "2026-02-10T08:12:30.123456789+0530"
    raw = f"<4>1 {original} synthetic-fw kernel - - - [UFW ALLOW] IN=eth0"
    event = UfwParser().parse(raw)

    assert event.original_timestamp == original
    expected = datetime(2026, 2, 10, 2, 42, 30, 123456, tzinfo=UTC)
    assert event.normalized_timestamp == expected
    assert "microsecond precision" in event.validation_warnings[0]


def test_unknown_local_offset_retains_the_known_utc_instant() -> None:
    original = "2026-02-10T08:12:30-00:00"
    event = UfwParser().parse(f"{original} synthetic-fw kernel: [UFW ALLOW] IN=eth0")

    assert event.original_timestamp == original
    assert event.normalized_timestamp == datetime(2026, 2, 10, 8, 12, 30, tzinfo=UTC)
    assert "unknown local offset" in event.validation_warnings[0]
