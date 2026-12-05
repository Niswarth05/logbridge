"""Shared conversions for source fields with known formats."""

import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import TypeVar

_SYSLOG_HEADER = re.compile(r"<[0-9]{1,3}>(?:1 )?")
_ISO_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?(?=\s|$)"
)
_LEGACY_TIMESTAMP = re.compile(
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +[0-9]{1,2} "
    r"[0-9]{2}:[0-9]{2}:[0-9]{2}(?=\s|$)"
)

_NUMERIC_OFFSET = re.compile(r"([+-])([0-9]{2}):?([0-9]{2})\Z")
_SUBSECOND = re.compile(r"\.([0-9]+)")
_PORT = re.compile(r"[0-9]{1,5}\Z")
_Value = TypeVar("_Value")


def split_syslog_timestamp(line: str) -> tuple[str | None, str | None, str]:
    """Return the original timestamp, any ambiguity warning, and the remaining text."""
    line = _SYSLOG_HEADER.sub("", line.lstrip(), count=1).lstrip()
    if match := _ISO_TIMESTAMP.match(line):
        return match[0], None, line[match.end() :].lstrip()
    if match := _LEGACY_TIMESTAMP.match(line):
        warning = "Original timestamp has no year or time zone."
        return match[0], warning, line[match.end() :].lstrip()
    return None, None, line


def convert_field(
    fields: dict[str, list[str | None]],
    warnings: list[str],
    name: str,
    converter: Callable[[str], _Value],
) -> _Value | None:
    """Convert an unambiguous field and leave failed conversions in the source map."""
    values = fields.get(name)
    if values is None:
        return None
    if len(values) != 1:
        warnings.append(f"Duplicate {name} fields were left unmapped.")
        return None

    value = values[0]
    if value is not None:
        try:
            converted = converter(value)
        except ValueError:
            pass
        else:
            del fields[name]
            return converted
    warnings.append(f"Invalid or unsupported {name} value was left unmapped.")
    return None


def parse_port(value: str) -> int:
    """Convert an ASCII decimal port to an integer in the transport range."""
    if not _PORT.fullmatch(value):
        raise ValueError("port must contain one to five ASCII digits")
    port = int(value)
    if port > 65535:
        raise ValueError("port must be between 0 and 65535")
    return port


def normalize_iso_timestamp(value: str) -> tuple[datetime | None, tuple[str, ...]]:
    """Convert an ISO timestamp to UTC when the source identifies an instant."""
    warnings: list[str] = []
    offset = _NUMERIC_OFFSET.search(value)
    if offset is not None:
        sign, hours, minutes = offset.groups()
        if int(hours) > 23 or int(minutes) > 59:
            return None, ("Invalid timestamp offset.",)
        if sign == "-" and hours == minutes == "00":
            warnings.append("Original timestamp uses an unknown local offset (-00:00).")

    try:
        timestamp = datetime.fromisoformat(value)
        if timestamp.utcoffset() is None:
            return None, ("Original timestamp has no time zone.",)
        normalized = timestamp.astimezone(UTC)
    except (ValueError, OverflowError):
        return None, ("Invalid original timestamp.",)

    fraction = _SUBSECOND.search(value)
    if fraction is not None and fraction.group(1)[6:].strip("0"):
        warnings.append("Normalized timestamp has microsecond precision.")
    return normalized, tuple(warnings)
