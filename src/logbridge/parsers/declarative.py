"""Execute validated parser definitions against one log record at a time."""

import re
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address

from logbridge.event import Event, IPAddress
from logbridge.normalization import (
    normalize_epoch,
    normalize_iso_timestamp,
    parse_network_protocol,
    parse_port,
)
from logbridge.parsers import ParseError, Parser
from logbridge.parsers.definition import (
    MAX_FIELDS,
    FieldMapping,
    ParserDefinition,
)
from logbridge.records import MAX_RECORD_BYTES, record_body
from logbridge.tabular import columns

_INTEGER = re.compile(r"[+-]?[0-9]{1,19}")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?P<offset>Z|[+-][0-9]{2}:?[0-9]{2})?"
)
_INTEGER_RANGES = {"http_status": (100, 599), "response_body_bytes": (0, 2**63 - 1)}


@dataclass(slots=True)
class _ExtractedRecord:
    fields: dict[str, list[str]]
    tokens: tuple[str, ...]


def _split(line: str, separator: str) -> list[str]:
    values = line.split(separator, MAX_FIELDS)
    if len(values) > MAX_FIELDS:
        raise ParseError("Record exceeds the declarative parser field limit.")
    return values


def _convert(mapping: FieldMapping, raw_value: str) -> IPAddress | str | int | bool:
    value = mapping.values.get(raw_value, raw_value) if mapping.values else raw_value
    match mapping.type:
        case "ip" | "ipv4" | "ipv6":
            address = ip_address(value)
            if mapping.type not in ("ip", f"ipv{address.version}"):
                raise ValueError("Unexpected IP address family.")
            return address
        case "port":
            return parse_port(value)
        case "integer":
            if not _INTEGER.fullmatch(value):
                raise ValueError("Expected an ASCII decimal integer.")
            number = int(value)
            lower, upper = _INTEGER_RANGES[mapping.target]
            if not lower <= number <= upper:
                raise ValueError("Integer outside the target range.")
            return number
        case "boolean":
            if value not in {"true", "false"}:
                raise ValueError("Expected a true or false value.")
            return value == "true"
        case "enum":
            if value not in mapping.allowed:
                raise ValueError("Value is outside the configured enumeration.")
            return value
        case "string":
            return value
        case _:
            raise ValueError("Unsupported field type.")


def _timestamp(value: str) -> tuple[datetime | None, tuple[str, ...]]:
    match = _TIMESTAMP.fullmatch(value)
    if match is None:
        raise ValueError("Expected an ISO timestamp with a full date and time.")
    normalized, warnings = normalize_iso_timestamp(value)
    if normalized is None:
        if match["offset"] is not None:
            raise ValueError("Invalid timestamp.")
        # Check calendar validity without inventing an implicit offset.
        datetime.fromisoformat(value)
    return normalized, warnings


def _invalid(mapping: FieldMapping, problem: str, warnings: list[str]) -> None:
    if mapping.required:
        raise ParseError(f"Required field {mapping.source} {problem}.")
    warnings.append(f"Field {mapping.source} {problem} and was left unmapped.")


class DeclarativeParser(Parser[_ExtractedRecord]):
    """Detect, extract, and normalize records using one approved definition."""

    def __init__(self, definition: ParserDefinition) -> None:
        self.definition = definition
        self.parser_id = definition.parser_id
        self.version = definition.version

    def _matches(self, line: str) -> bool:
        return line.startswith(self.definition.prefix) and all(
            literal in line for literal in self.definition.contains
        )

    def _native_fields(self, raw_log: str) -> _ExtractedRecord:
        spec = self.definition.extraction
        assert spec.delimiter is not None
        parts = columns(raw_log, spec.delimiter)
        if parts == spec.headers or (
            spec.delimiter == "\t" and parts[0].startswith("#")
        ):
            raise ParseError(
                "Header or Zeek metadata is not an event. Supply data rows only."
            )
        if len(parts) != len(spec.fields):
            raise ParseError(f"Expected exactly {len(spec.fields)} columns.")
        fields = {key: [value] for key, value in zip(spec.fields, parts, strict=True)}
        if not self.definition.explicit_only:
            try:
                for mapping in self.definition.mappings:
                    value = fields[mapping.source][0]
                    if mapping.target in (
                        "source_ip",
                        "destination_ip",
                        "source_port",
                        "destination_port",
                    ):
                        _convert(mapping, value)
                    elif mapping.target == "network_protocol":
                        parse_network_protocol(value)
                        _convert(mapping, value)
            except ValueError as exc:
                raise ParseError(
                    "Record does not match the reviewed flow constraints."
                ) from exc
        return _ExtractedRecord(fields, ())

    def detect(self, raw_log: str) -> bool:
        """Only participate in automatic selection with a reviewed detector."""
        if self.definition.explicit_only:
            return False
        if self.definition.schema_version == 2:
            spec = self.definition.extraction
            if len(raw_log) > MAX_RECORD_BYTES or spec.delimiter not in raw_log:
                return False
            try:
                self._native_fields(raw_log)
            except ParseError:
                return False
            return True
        if not raw_log.startswith(self.definition.prefix):
            return False
        try:
            line = record_body(raw_log)
        except ParseError:
            return False
        return self._matches(line)

    def extract(self, raw_log: str) -> _ExtractedRecord:
        """Extract bounded source fields and preserve tokens outside the schema."""
        if self.definition.schema_version == 2:
            return self._native_fields(raw_log)
        line = record_body(raw_log)
        if not self._matches(line):
            raise ParseError("Record does not match the parser definition.")

        extraction = self.definition.extraction
        if extraction.kind == "delimited":
            assert extraction.delimiter is not None
            parts = _split(line, extraction.delimiter)
            fields = {
                name: [value]
                for name, value in zip(extraction.fields, parts, strict=False)
            }
            return _ExtractedRecord(fields, tuple(parts[len(extraction.fields) :]))

        assert extraction.separator is not None and extraction.assignment is not None
        fields: dict[str, list[str]] = {}
        tokens: list[str] = []
        for token in _split(line, extraction.separator):
            if not token:
                continue
            key, assignment, value = token.partition(extraction.assignment)
            if key and assignment:
                fields.setdefault(key, []).append(value)
            else:
                tokens.append(token)
        if not fields:
            raise ParseError("Record contains no key-value assignments.")
        return _ExtractedRecord(fields, tuple(tokens))

    def normalize(self, raw_log: str, extracted: _ExtractedRecord) -> Event:
        """Apply explicit mappings and retain evidence for unsuccessful conversions."""
        remaining = extracted.fields.copy()
        warnings: list[str] = []
        normalized: dict[str, IPAddress | str | int | bool] = {}
        original_timestamp = None
        normalized_timestamp = None
        for mapping in self.definition.mappings:
            values = remaining.get(mapping.source)
            if not values or (len(values) == 1 and not values[0].strip()):
                if mapping.required:
                    raise ParseError(f"Missing required field {mapping.source}.")
                continue
            if len(values) != 1:
                _invalid(mapping, "is repeated", warnings)
                continue

            raw_value = values[0]
            try:
                if mapping.type in ("unix_seconds", "unix_milliseconds"):
                    original_timestamp = raw_value
                    normalized_timestamp = normalize_epoch(raw_value, mapping.type)
                elif mapping.type == "timestamp":
                    original_timestamp = raw_value
                    normalized_timestamp, timestamp_warnings = _timestamp(raw_value)
                    warnings.extend(timestamp_warnings)
                else:
                    normalized[mapping.target] = _convert(mapping, raw_value)
            except ValueError:
                _invalid(mapping, "has an invalid value", warnings)
            else:
                del remaining[mapping.source]

        return Event(
            raw_log=raw_log,
            category=self.definition.category,
            event_type=self.definition.event_type,
            source_type=self.definition.source_type,
            parser_id=self.parser_id,
            parser_version=self.version,
            original_timestamp=original_timestamp,
            normalized_timestamp=normalized_timestamp,
            unmapped_fields={name: tuple(values) for name, values in remaining.items()},
            unmapped_tokens=extracted.tokens,
            validation_warnings=tuple(warnings),
            **normalized,
        )
