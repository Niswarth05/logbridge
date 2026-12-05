"""Parse access records in Nginx's predefined combined format."""

import re
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address

from logbridge.event import Event
from logbridge.normalization import convert_field, normalize_iso_timestamp
from logbridge.parsers import ParseError, Parser

_QUOTED = r'"[^"\\]*(?:\\.[^"\\]*)*"'
_COMBINED = re.compile(
    rf"(?P<address>\S+) - (?P<username>\S+) \[(?P<timestamp>[^]]+)\] "
    rf"(?P<request>{_QUOTED}) (?P<status>\S+) (?P<body_bytes>\S+) "
    rf"(?P<referer>{_QUOTED}) (?P<user_agent>{_QUOTED})"
)
_REQUEST_LINE = re.compile(
    r"(?P<method>[!#$%&'*+.^_`|~0-9A-Za-z-]+) (?P<target>\S+) "
    r"HTTP/(?P<version>[0-9]+(?:\.[0-9]+)?)"
)
_TIME_LOCAL = re.compile(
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
_BODY_BYTES = re.compile(r"[0-9]{1,20}")


@dataclass(frozen=True, slots=True)
class NginxRecord:
    """Source values from a combined access record before normalization."""

    address: str
    username: str
    timestamp: str
    request: str
    status: str
    body_bytes: str
    referer: str
    user_agent: str


class NginxParser(Parser[NginxRecord]):
    """Parse one HTTP activity event from a combined access record."""

    parser_id = "nginx"
    version = "0.1.0"

    def detect(self, raw_log: str) -> bool:
        """Recognize the combined record structure before validating values."""
        try:
            self.extract(raw_log)
        except ParseError:
            return False
        return True

    def extract(self, raw_log: str) -> NginxRecord:
        """Extract the combined fields and preserve the text inside quotes."""
        line = raw_log.removesuffix("\n").removesuffix("\r")
        if "\n" in line or "\r" in line:
            raise ParseError("Expected a single log record.")
        record = _COMBINED.fullmatch(line)
        if record is None:
            raise ParseError("Expected an Nginx combined access record.")

        return NginxRecord(
            address=record["address"],
            username=record["username"],
            timestamp=record["timestamp"],
            request=record["request"][1:-1],
            status=record["status"],
            body_bytes=record["body_bytes"],
            referer=record["referer"][1:-1],
            user_agent=record["user_agent"][1:-1],
        )

    def normalize(self, raw_log: str, extracted: NginxRecord) -> Event:
        """Map observed client and HTTP fields and retain invalid source values."""
        original_timestamp = _observed(extracted.timestamp)
        timestamp = None
        warnings: list[str] = []
        if original_timestamp is not None:
            timestamp, timestamp_warnings = _normalize_time_local(original_timestamp)
            warnings.extend(timestamp_warnings)

        fields: dict[str, list[str | None]] = {
            name: [value]
            for name, value in (
                ("source_ip", extracted.address),
                ("request", extracted.request),
                ("http_status", extracted.status),
                ("response_body_bytes", extracted.body_bytes),
            )
            if value != "-"
        }
        source_ip = convert_field(fields, warnings, "source_ip", ip_address)
        request = convert_field(fields, warnings, "request", _parse_request)
        status = convert_field(fields, warnings, "http_status", _parse_status)
        body_bytes = convert_field(
            fields, warnings, "response_body_bytes", _parse_body_bytes
        )

        return Event(
            raw_log=raw_log,
            category="network",
            event_type="http_activity",
            source_type="nginx_access",
            parser_id=self.parser_id,
            parser_version=self.version,
            original_timestamp=original_timestamp,
            normalized_timestamp=timestamp,
            source_ip=source_ip,
            username=_observed(extracted.username),
            http_method=request["method"] if request is not None else None,
            request_target=request["target"] if request is not None else None,
            http_version=request["version"] if request is not None else None,
            http_status=status,
            response_body_bytes=body_bytes,
            referer=_observed(extracted.referer),
            user_agent=_observed(extracted.user_agent),
            unmapped_fields={name: tuple(values) for name, values in fields.items()},
            validation_warnings=tuple(warnings),
        )


def _observed(value: str) -> str | None:
    return None if value == "-" else value


def _normalize_time_local(value: str) -> tuple[datetime | None, tuple[str, ...]]:
    match = _TIME_LOCAL.fullmatch(value)
    if match is None or match["month"] not in _MONTHS:
        return None, ("Invalid original timestamp.",)

    month = _MONTHS[match["month"]]
    offset = match["offset"] or ""
    iso = f"{match['year']}-{month}-{match['day']}T{match['clock']}{offset}"
    return normalize_iso_timestamp(iso)


def _parse_request(value: str) -> re.Match[str]:
    match = _REQUEST_LINE.fullmatch(value)
    if match is None:
        raise ValueError("invalid HTTP request line")
    return match


def _parse_status(value: str) -> int:
    if not _STATUS.fullmatch(value):
        raise ValueError("HTTP status must be a three-digit code from 100 to 599")
    return int(value)


def _parse_body_bytes(value: str) -> int:
    if not _BODY_BYTES.fullmatch(value):
        raise ValueError("response body bytes must be a nonnegative decimal count")
    return int(value)
