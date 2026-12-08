"""Extract Linux UFW kernel firewall records and normalize packet fields."""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from ipaddress import ip_address

from logbridge.event import Event
from logbridge.normalization import (
    convert_field,
    normalize_iso_timestamp,
    parse_port,
    split_syslog_timestamp,
)
from logbridge.parsers import ParseError, Parser

_MARKER = re.compile(r"\[UFW ([A-Z]+(?: [A-Z]+)*)\]")
_ACTIONS = {"BLOCK": "block", "ALLOW": "allow"}
_FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")
_FLAG = re.compile(r"[A-Z][A-Z0-9_]*")
# Match only the opening bracket so adjacent groups consume each suffix once.
_PACKET_TOKEN = re.compile(r"\[|[^\s\[]\S*")
_BRACKET = re.compile(r"\[|\]")
_UPTIME = re.compile(r"\[ *[0-9]+\.[0-9]+\]$")
_KERNEL_PREAMBLE = re.compile(
    r"(?:[A-Za-z0-9_.-]+[ \t]+)?kernel"
    r"(?:(?:\[[0-9]+\])?:|[ \t]+(?:[0-9]+|-)[ \t]+\S+[ \t]+-)"
)
_PROTOCOLS = {"TCP", "UDP", "ICMP", "ICMPV6"}


@dataclass(slots=True)
class UfwRecord:
    """Packet fields in their original representation, before normalization."""

    verdict: str
    fields: dict[str, list[str | None]]
    unmapped_tokens: tuple[str, ...]
    original_timestamp: str | None
    timestamp_warning: str | None


class UfwParser(Parser[UfwRecord]):
    """Parse UFW BLOCK and ALLOW packet records from kernel text logs."""

    parser_id = "ufw"
    version = "0.1.0"

    def detect(self, raw_log: str) -> bool:
        """Recognize a supported marker at the start of a UFW kernel message."""
        marker = _MARKER.search(raw_log)
        if marker is None or marker[1] not in _ACTIONS:
            return False
        _, _, preamble = split_syslog_timestamp(raw_log[: marker.start()])
        preamble = _UPTIME.sub("", preamble.rstrip()).rstrip()
        return not preamble or _KERNEL_PREAMBLE.fullmatch(preamble) is not None

    def extract(self, raw_log: str) -> UfwRecord:
        """Extract flat key-value fields, flags, and uninterpreted packet text."""
        marker = _MARKER.search(raw_log)
        if marker is None or marker[1] not in _ACTIONS:
            raise ParseError("Expected a UFW BLOCK or ALLOW marker.")
        line = raw_log.removesuffix("\n").removesuffix("\r")
        if "\n" in line or "\r" in line:
            raise ParseError("Expected a single log record.")

        fields: dict[str, list[str | None]] = {}
        unmapped_tokens: list[str] = []
        has_assignment = False
        for token in _packet_tokens(line, marker.end()):
            key, separator, value = token.partition("=")
            if separator and _FIELD_NAME.fullmatch(key):
                fields.setdefault(key, []).append(value)
                has_assignment = True
            elif _FLAG.fullmatch(token):
                fields.setdefault(token, []).append(None)
            else:
                unmapped_tokens.append(token)
        if not has_assignment:
            raise ParseError("UFW record has no packet key-value fields.")

        timestamp, warning = _extract_timestamp(line[: marker.start()])
        return UfwRecord(marker[1], fields, tuple(unmapped_tokens), timestamp, warning)

    def normalize(self, raw_log: str, extracted: UfwRecord) -> Event:
        """Convert supported fields and retain all other packet evidence."""
        remaining = dict(extracted.fields)
        warnings: list[str] = []
        timestamp = None
        if extracted.timestamp_warning is not None:
            warnings.append(extracted.timestamp_warning)
        elif extracted.original_timestamp is not None:
            timestamp, timestamp_warnings = normalize_iso_timestamp(
                extracted.original_timestamp
            )
            warnings.extend(timestamp_warnings)
        if extracted.unmapped_tokens:
            warnings.append("Some packet text could not be mapped to fields.")

        source_ip = convert_field(remaining, warnings, "SRC", ip_address)
        destination_ip = convert_field(remaining, warnings, "DST", ip_address)
        source_port = convert_field(remaining, warnings, "SPT", parse_port)
        destination_port = convert_field(remaining, warnings, "DPT", parse_port)
        protocol = convert_field(remaining, warnings, "PROTO", _protocol)
        input_interface = convert_field(remaining, warnings, "IN", str)
        output_interface = convert_field(remaining, warnings, "OUT", str)
        return Event(
            raw_log=raw_log,
            category="network",
            event_type="firewall",
            source_type="linux_ufw",
            parser_id=self.parser_id,
            parser_version=self.version,
            original_timestamp=extracted.original_timestamp,
            normalized_timestamp=timestamp,
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            network_protocol=protocol,
            action=_ACTIONS[extracted.verdict],
            input_interface=input_interface,
            output_interface=output_interface,
            unmapped_fields={name: tuple(values) for name, values in remaining.items()},
            unmapped_tokens=extracted.unmapped_tokens,
            validation_warnings=tuple(warnings),
        )


def _packet_tokens(line: str, start: int) -> Iterator[str]:
    """Keep bracketed packet details opaque to the outer packet parser."""
    while match := _PACKET_TOKEN.search(line, start):
        start = match.end()
        if match[0] == "[":
            start = _bracket_end(line, match.start())
        yield line[match.start() : start]


def _bracket_end(line: str, start: int) -> int:
    depth = 0
    for match in _BRACKET.finditer(line, start):
        depth += 1 if match[0] == "[" else -1
        if depth == 0:
            return match.end()
    return len(line)


def _extract_timestamp(prefix: str) -> tuple[str | None, str | None]:
    timestamp, warning, remainder = split_syslog_timestamp(prefix)
    if timestamp is not None:
        return timestamp, warning
    if match := _UPTIME.search(remainder.rstrip()):
        return match[0], "Original timestamp is relative kernel time."
    return None, None


def _protocol(value: str) -> str:
    protocol = value.upper()
    if not value.isascii() or protocol not in _PROTOCOLS:
        raise ValueError("unsupported network protocol")
    return protocol
