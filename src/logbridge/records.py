"""Shared text limits for declarative parsing and unknown-format discovery."""

import re

from logbridge.parsers import ParseError

MAX_FIELDS = 64
MAX_RECORD_BYTES = 65536
_CONTROLS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")


def record_body(raw_log: str) -> str:
    """Validate a single bounded text record and remove one LF or CRLF."""
    if len(raw_log) > MAX_RECORD_BYTES:
        raise ParseError("Record exceeds the 65536 byte limit.")
    try:
        size = len(raw_log.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise ParseError("Record is not valid UTF-8 text.") from error
    if size > MAX_RECORD_BYTES:
        raise ParseError("Record exceeds the 65536 byte limit.")
    line = (
        raw_log.removesuffix("\r\n")
        if raw_log.endswith("\r\n")
        else raw_log.removesuffix("\n")
    )
    if not line.strip() or _CONTROLS.search(line):
        raise ParseError(
            "Expected a single nonempty log record without control characters."
        )
    return line
