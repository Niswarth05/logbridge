"""Shared conversions for source fields with known formats."""

import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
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
_PROTOCOLS = {"TCP", "UDP", "ICMP", "ICMPV6"}
TIME_LOCAL = re.compile(
    r"(?P<day>[0-9]{2})/(?P<month>[A-Z][a-z]{2})/(?P<year>[0-9]{4}):"
    r"(?P<clock>[0-9]{2}:[0-9]{2}:[0-9]{2})(?: (?P<offset>[+-][0-9]{4}))?"
)
_MONTHS = {
    name: f"{number:02}"
    for number, name in enumerate(
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1
    )
}
_STATUS = re.compile(r"[1-5][0-9]{2}")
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


def parse_network_protocol(value: str) -> str:
    """Normalize a supported ASCII network protocol name."""
    protocol = value.upper()
    if not value.isascii() or protocol not in _PROTOCOLS:
        raise ValueError("unsupported network protocol")
    return protocol


def parse_http_status(value: str) -> int:
    """Validate a three-digit HTTP response status."""
    if not _STATUS.fullmatch(value):
        raise ValueError("HTTP status must be a three-digit code from 100 to 599")
    return int(value)


def normalize_time_local(value: str) -> tuple[datetime | None, tuple[str, ...]]:
    """Validate a combined-log local time without its surrounding brackets."""
    match = TIME_LOCAL.fullmatch(value)
    if match is None or match["month"] not in _MONTHS:
        return None, ("Invalid original timestamp.",)

    month = _MONTHS[match["month"]]
    offset = match["offset"] or ""
    iso = f"{match['year']}-{month}-{match['day']}T{match['clock']}{offset}"
    return normalize_iso_timestamp(iso)


_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_SECONDS = re.compile(r"-?(?:0|[1-9][0-9]{0,11})(?:\.[0-9]{1,6})?")
_MILLISECONDS = re.compile(r"-?(?:0|[1-9][0-9]{0,14})")


def normalize_epoch(value: str, unit: str) -> datetime:
    """Convert an explicitly typed Unix quantity exactly, without floats or local time."""
    if unit == "unix_seconds" and _SECONDS.fullmatch(value):
        whole, _, fraction = value.removeprefix("-").partition(".")
        micros = int(whole) * 1_000_000 + int(fraction.ljust(6, "0"))
        if value.startswith("-"):
            micros = -micros
    elif unit == "unix_milliseconds" and _MILLISECONDS.fullmatch(value):
        micros = int(value) * 1000
    else:
        raise ValueError("Expected explicit Unix seconds or integer milliseconds.")
    try:
        return _EPOCH + timedelta(microseconds=micros)
    except OverflowError as exc:
        raise ValueError("Unix time outside the supported calendar range.") from exc
