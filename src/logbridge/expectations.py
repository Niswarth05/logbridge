"""Validate independent sample labels without consulting any parser definition."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from types import MappingProxyType

from logbridge.json_input import decode_json, read_regular_file
from logbridge.parsers import ParseError
from logbridge.records import record_body

MAX_BYTES = 256 * 1024
MAX_SAMPLES = 256
_CLASSIFICATION = {"category", "event_type", "source_type"}
_IP_FIELDS = {"source_ip", "destination_ip"}
_RANGES = {
    "source_port": (0, 65535),
    "destination_port": (0, 65535),
    "http_status": (100, 599),
    "response_body_bytes": (0, 2**63 - 1),
}
_FIELDS = (
    _CLASSIFICATION
    | _IP_FIELDS
    | _RANGES.keys()
    | {
        "original_timestamp",
        "normalized_timestamp",
        "network_protocol",
        "action",
        "outcome",
        "input_interface",
        "output_interface",
        "username",
        "auth_method",
        "invalid_user",
        "http_method",
        "request_target",
        "http_version",
        "referer",
        "user_agent",
    }
)
_INSTANT = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
Value = str | int | bool | None


@dataclass(frozen=True, slots=True)
class Sample:
    """A single source record with zero or more independently asserted values."""

    sample_id: str
    record: str
    expected: Mapping[str, Value]


@dataclass(frozen=True, slots=True)
class Expectations:
    """An explicit assessment scope and validated samples in input order."""

    fields: tuple[str, ...]
    samples: tuple[Sample, ...]


def _canonical(field: str, value: object) -> Value:
    if value is None and field not in _CLASSIFICATION:
        return None
    if field in _RANGES:
        low, high = _RANGES[field]
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"expected an integer from {low} to {high}")
        return value
    if field == "invalid_user":
        if type(value) is not bool:
            raise ValueError("expected a boolean")
        return value
    if (
        not isinstance(value, str)
        or not value.strip()
        or not value.replace("\t", " ").isprintable()
    ):
        raise ValueError("expected nonempty printable text")
    if field in _IP_FIELDS:
        try:
            return str(ip_address(value))
        except ValueError:
            raise ValueError("expected an IPv4 or IPv6 address") from None
    if field == "normalized_timestamp":
        if not _INSTANT.fullmatch(value) or value.endswith("-00:00"):
            raise ValueError("expected an ISO timestamp with Z or a known UTC offset")
        try:
            return datetime.fromisoformat(value).astimezone(UTC).isoformat()
        except (OverflowError, ValueError):
            raise ValueError("invalid calendar date or time") from None
    return value


def parse_expectations(payload: bytes) -> Expectations:
    """Validate a complete v1 labeling file before any candidate is executed."""
    if len(payload) > MAX_BYTES:
        raise ValueError(f"Expectations exceed the {MAX_BYTES}-byte limit.")
    root = decode_json(payload, "Expectations")
    if not isinstance(root, dict) or root.keys() != {
        "schema_version",
        "fields",
        "samples",
    }:
        raise ValueError(
            "Expectations require exactly schema_version, fields and samples."
        )
    if type(root["schema_version"]) is not int or root["schema_version"] != 1:
        raise ValueError("Use expectation schema_version 1.")
    fields = root["fields"]
    if (
        not isinstance(fields, list)
        or not 1 <= len(fields) <= len(_FIELDS)
        or any(not isinstance(k, str) or k not in _FIELDS for k in fields)
        or len(set(fields)) != len(fields)
    ):
        raise ValueError("fields must list unique supported normalized field names.")
    rows = root["samples"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_SAMPLES:
        raise ValueError(f"Provide 1 to {MAX_SAMPLES} samples.")

    samples = []
    ids: set[str] = set()
    bodies: set[str] = set()
    for index, row in enumerate(rows, 1):
        label = f"Sample {index}"
        if not isinstance(row, dict) or row.keys() != {"id", "record", "expected"}:
            raise ValueError(f"{label} requires exactly id, record and expected.")
        name = row["id"]
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name)
            or name in ids
        ):
            raise ValueError(
                f"{label} requires a unique 1-64 character ASCII identifier."
            )
        ids.add(name)
        raw = row["record"]
        if not isinstance(raw, str):
            raise ValueError(f"{label} requires a text record.")
        try:
            body = record_body(raw)
        except ParseError as error:
            raise ValueError(f"{label}: {error}") from error
        if body in bodies:
            raise ValueError(f"{label} repeats an earlier record.")
        bodies.add(body)
        values = row["expected"]
        if not isinstance(values, dict) or not values.keys() <= set(fields):
            raise ValueError(
                f"{label}.expected must be an object limited to the declared fields."
            )
        expected = {}
        for field, value in values.items():
            try:
                expected[field] = _canonical(field, value)
            except ValueError as error:
                raise ValueError(f"{label}.expected.{field}: {error}.") from error
        samples.append(Sample(name, raw, MappingProxyType(expected)))
    return Expectations(tuple(fields), tuple(samples))


def load_expectations(path: Path) -> Expectations:
    """Load bounded labels from a local regular file."""
    return parse_expectations(read_regular_file(path, MAX_BYTES, "Expectations"))
