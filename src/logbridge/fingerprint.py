"""Versioned structural fingerprints for unknown log records."""

import json
import re
from collections.abc import Iterator
from hashlib import sha256
from ipaddress import ip_address

from logbridge.records import record_body

FINGERPRINT_VERSION = 1
SEPARATORS = " |,;\t"
_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}=")
_NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_MONTH = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
_TIME = r"[0-9]{2}:[0-9]{2}:[0-9]{2}"
_TIMESTAMP = re.compile(
    rf"[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}[T ]{_TIME}"
    r"(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:?[0-9]{2})?"
    rf"|{_MONTH} {{1,2}}[0-9]{{1,2}} {_TIME}"
    rf"|\[[0-9]{{2}}/{_MONTH}/[0-9]{{4}}:{_TIME} [+-][0-9]{{4}}\]"
)


def _value_kind(value: str) -> str:
    if len(value) <= 64 and ("." in value or ":" in value):
        try:
            ip_address(value)
        except ValueError:
            pass
        else:
            return "ip"
    return "number" if _NUMBER.fullmatch(value) else "text"


def _quoted_field(line: str, start: int) -> tuple[str, int]:
    quote = line[start]
    index = start + 1
    while index < len(line):
        if line[index] == quote:
            return f"quoted:{quote}", index + 1
        index += 2 if line[index] == "\\" else 1
    return f"unclosed:{quote}", len(line)


def iter_tokens(line: str) -> Iterator[tuple[str, str]]:
    """Yield v1 shape tokens and their original text from a validated record body."""
    index = 0
    while index < len(line):
        char = line[index]
        if char in SEPARATORS:
            start = index
            index += 1
            if char == " ":
                while index < len(line) and line[index] == " ":
                    index += 1
            yield char, line[start:index]
            continue

        if key := _KEY.match(line, index):
            yield f"key:{key[0][:-1]}", key[0]
            index = key.end()
            if index == len(line) or line[index] in SEPARATORS:
                continue
            char = line[index]

        stamp = _TIMESTAMP.match(line, index)
        if stamp and (stamp.end() == len(line) or line[stamp.end()] in SEPARATORS):
            yield "timestamp", stamp[0]
            index = stamp.end()
            continue

        if char in {"'", '"'}:
            kind, end = _quoted_field(line, index)
        else:
            end = index + 1
            while end < len(line) and line[end] not in SEPARATORS:
                end += 1
            kind = _value_kind(line[index:end])
        yield kind, line[index:end]
        index = end


def structural_fingerprint(text: str) -> str:
    """Hash the ordered shape of one validated UTF-8 log record.

    Preserve field names and separators. Replace values with structural
    classes and exclude one trailing LF or CRLF from fingerprinting.
    """
    body = record_body(text)
    tokens = [shape for shape, _ in iter_tokens(body)]
    shape = json.dumps([FINGERPRINT_VERSION, tokens], separators=(",", ":"))
    return sha256(shape.encode("ascii")).hexdigest()
