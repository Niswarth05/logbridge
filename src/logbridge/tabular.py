"""Strict, single-record CSV dialect and untrusted operator header input."""

import csv
import re
from dataclasses import dataclass

from logbridge.parsers import ParseError
from logbridge.records import MAX_FIELDS, MAX_RECORD_BYTES, record_body

DELIMITERS = (",", "\t", "|")
_HEADER = re.compile(r"[A-Za-z_][A-Za-z0-9_.() -]{0,63}")
_ZEEK = {"#set_separator", "#unset_field", "#empty_field", "#path", "#open", "#types"}
FLOW_TARGETS = frozenset(
    {
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "network_protocol",
    }
)


def columns(raw: str, delimiter: str) -> tuple[str, ...]:
    """Cap width before allocation and reject quotes inside bare fields."""
    if delimiter not in DELIMITERS:
        raise ParseError("Choose comma, tab or pipe.")
    if len(raw) > MAX_RECORD_BYTES:
        raise ParseError("Record exceeds the 65536 byte limit.")
    if "\n" in raw.removesuffix("\n") or "\r" in raw.removesuffix("\r\n"):
        raise ParseError("Multiline records are unsupported.")
    body = record_body(raw)
    start = True
    quoted = False
    width = 1
    i = 0
    while i < len(body):
        char = body[i]
        if quoted:
            if char == '"':
                if body.startswith('""', i):
                    i += 1
                else:
                    quoted = False
        elif char == delimiter:
            width += 1
            if width > MAX_FIELDS:
                raise ParseError("Too many columns. Use at most 64.")
            start = True
            i += 1
            continue
        elif char == '"':
            if not start:
                raise ParseError("Unexpected quote in a bare field.")
            quoted = True
        start = False
        i += 1
    if quoted:
        raise ParseError("Unclosed quote. Multiline records are unsupported.")
    try:
        return tuple(next(csv.reader([body], delimiter=delimiter, strict=True)))
    except csv.Error as exc:
        raise ParseError("Malformed quoted field.") from exc


def valid_headers(headers: tuple[str, ...]) -> bool:
    """Accept only bounded, distinct column labels, including spaced CSV names."""
    return all(
        isinstance(h, str) and _HEADER.fullmatch(h) and h == h.strip() for h in headers
    ) and len({h.casefold() for h in headers}) == len(headers)


@dataclass(frozen=True, slots=True)
class PositionSchema:
    """An operator choice, always rechecked against the retained rows."""

    delimiter: str
    header: str = ""
    automatic: bool = False
    zeek_time: bool = False

    def connection_types(self, labels: tuple[str, ...]) -> bool:
        """Require a confirmed Zeek conn declaration and correctly typed endpoint quartet."""
        from logbridge.field_aliases import ZEEK

        lines = self.header.replace("\r\n", "\n").split("\n")
        declared = next(
            (line.split("\t")[1:] for line in lines if line.startswith("#types\t")), []
        )
        types = dict(zip(labels, declared, strict=False))
        conn = (
            "#path\tconn" in lines
            and types.get("proto") == "enum"
            and all(
                types.get(k) == ("addr" if k.endswith("_h") else "port") for k in ZEEK
            )
        )
        if (
            type(self.zeek_time) is not bool
            or self.zeek_time
            and (not conn or types.get("ts") != "time")
        ):
            raise ParseError(
                "Unix time requires Zeek conn metadata with a typed ts column."
            )
        return conn

    def labels(self, width: int) -> tuple[str, ...]:
        """Parse pasted names or Zeek declarations without executing metadata."""
        if self.delimiter not in DELIMITERS or type(self.automatic) is not bool:
            raise ParseError("Invalid column settings.")
        if not self.header:
            return ()
        if len(self.header) > 8192:
            raise ParseError("Header exceeds 8192 characters.")
        lines = self.header.replace("\r\n", "\n").removesuffix("\n").split("\n")
        if lines[0].startswith("#"):
            if self.delimiter != "\t" or len(lines) > 8:
                raise ParseError(
                    "Zeek metadata requires tab separation and up to eight declarations."
                )
            seen = set()
            names = None
            for line in lines:
                record_body(line)
                if line.startswith("#separator "):
                    tag, _, value = line.partition(" ")
                    if value != r"\x09":
                        raise ParseError("Only the Zeek tab separator is supported.")
                else:
                    tag, sep, value = line.partition("\t")
                    if not sep or not value or tag not in _ZEEK | {"#fields"}:
                        raise ParseError(
                            "Unsupported Zeek declaration. Supply #fields with tab-separated names."
                        )
                    if tag == "#fields":
                        names = value
                    if tag == "#types" and value.count("\t") + 1 != width:
                        raise ParseError("Zeek type count differs from the data width.")
                if tag in seen:
                    raise ParseError("Duplicate Zeek declaration.")
                seen.add(tag)
            if names is None:
                raise ParseError("Supply the Zeek #fields declaration.")
        elif len(lines) == 1:
            names = lines[0]
        else:
            raise ParseError("Supply one header row or supported Zeek declarations.")
        labels = columns(names, self.delimiter)
        if len(labels) != width or not valid_headers(labels):
            raise ParseError(
                "Supply one unique name per column, up to 64 characters each."
            )
        return labels
