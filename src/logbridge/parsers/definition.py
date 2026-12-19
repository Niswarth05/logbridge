"""Bounded loading and validation for versioned declarative parser definitions."""

import json
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from logbridge.records import MAX_FIELDS as MAX_FIELDS
from logbridge.records import MAX_RECORD_BYTES as MAX_RECORD_BYTES
from logbridge.tabular import DELIMITERS, FLOW_TARGETS, valid_headers

MAX_DEFINITION_BYTES = 65536


_PARSER_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_SOURCE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")
_ROOT_KEYS = frozenset(
    {
        "schema_version",
        "parser_id",
        "version",
        "name",
        "description",
        "detect",
        "extract",
        "event",
        "mappings",
    }
)
_STRING_TYPES = frozenset({"string", "enum"})
_TARGET_TYPES = {
    "source_ip": frozenset({"ip", "ipv4", "ipv6"}),
    "destination_ip": frozenset({"ip", "ipv4", "ipv6"}),
    "source_port": frozenset({"port"}),
    "destination_port": frozenset({"port"}),
    "http_status": frozenset({"integer"}),
    "response_body_bytes": frozenset({"integer"}),
    "timestamp": frozenset({"timestamp", "unix_seconds", "unix_milliseconds"}),
    "invalid_user": frozenset({"boolean"}),
    **dict.fromkeys(
        (
            "network_protocol",
            "action",
            "outcome",
            "input_interface",
            "output_interface",
            "username",
            "auth_method",
            "http_method",
            "request_target",
            "http_version",
            "referer",
            "user_agent",
        ),
        _STRING_TYPES,
    ),
}


class DefinitionError(ValueError):
    """A malformed, unsupported, or unavailable parser definition."""


@dataclass(frozen=True, slots=True)
class Extraction:
    """A validated delimiter or key/value extraction policy."""

    kind: str
    delimiter: str | None = None
    fields: tuple[str, ...] = ()
    separator: str | None = None
    assignment: str | None = None
    headers: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FieldMapping:
    """An explicit source field conversion into one normalized target."""

    source: str
    target: str
    type: str
    required: bool
    values: Mapping[str, str]
    allowed: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ParserDefinition:
    """Validated settings and explicit event classification."""

    parser_id: str
    version: str
    name: str
    description: str
    prefix: str
    contains: tuple[str, ...]
    extraction: Extraction
    mappings: tuple[FieldMapping, ...]
    category: str
    event_type: str
    source_type: str
    schema_version: int = 1
    explicit_only: bool = False


def valid_source_name(text: str) -> bool:
    """Return whether a declared source identifier has the supported syntax."""
    return _SOURCE_NAME.fullmatch(text) is not None


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise DefinitionError("Definition contains a duplicate JSON key.")
        result[key] = value
    return result


def _nonstandard_number(_text: str) -> object:
    raise DefinitionError("Definition contains a nonstandard JSON number.")


def _read_file(path: Path) -> bytes:
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise DefinitionError(
                "Definition must be a regular file, without a symlink."
            )
        # Where available, enforce both constraints at open time too, so replacing
        # the path with a symlink or FIFO after lstat cannot redirect or hang a read.
        flags = (
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        with os.fdopen(os.open(path, flags), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise DefinitionError("Definition must be a regular file.")
            payload = stream.read(MAX_DEFINITION_BYTES + 1)
    except OSError as error:
        raise DefinitionError("Cannot read the definition file.") from error
    if len(payload) > MAX_DEFINITION_BYTES:
        raise DefinitionError("Definition exceeds the 65536-byte limit.")
    return payload


def _object(
    value: object,
    label: str,
    *,
    required: frozenset[str],
    optional: frozenset[str] = frozenset(),
) -> dict[str, object]:
    if not isinstance(value, dict):
        raise DefinitionError(f"{label} must be a JSON object.")
    missing = required - value.keys()
    if missing:
        raise DefinitionError(f"{label} is missing {', '.join(sorted(missing))}.")
    if value.keys() - required - optional:
        raise DefinitionError(f"{label} contains an unsupported key.")
    return value


def _text(value: object, label: str, limit: int, *, literal: bool = False) -> str:
    if isinstance(value, str) and 1 <= len(value) <= limit:
        printable = value.replace("\t", " ") if literal else value
        if printable.isprintable() and (literal or value.strip()):
            return value
    raise DefinitionError(f"{label} must contain 1 to {limit} printable characters.")


def _items(value: object, label: str, minimum: int, maximum: int) -> list[object]:
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise DefinitionError(
            f"{label} must be an array with {minimum} to {maximum} entries."
        )
    return value


def _source(value: object, label: str) -> str:
    if not isinstance(value, str) or not valid_source_name(value):
        raise DefinitionError(f"{label} must be a valid source field name.")
    return value


def _extraction(value: object) -> Extraction:
    kind = value.get("kind") if isinstance(value, dict) else None
    if kind == "delimited":
        obj = _object(
            value, "extract", required=frozenset({"kind", "delimiter", "fields"})
        )
        fields = tuple(
            _source(field, "extract.fields entry")
            for field in _items(obj["fields"], "extract.fields", 1, MAX_FIELDS)
        )
        if len(set(fields)) != len(fields):
            raise DefinitionError("extract.fields contains a duplicate source field.")
        return Extraction(
            kind=kind,
            delimiter=_text(obj["delimiter"], "extract.delimiter", 16, literal=True),
            fields=fields,
        )
    if kind == "key_value":
        obj = _object(
            value, "extract", required=frozenset({"kind", "separator", "assignment"})
        )
        separator = _text(obj["separator"], "extract.separator", 16, literal=True)
        assignment = _text(obj["assignment"], "extract.assignment", 16, literal=True)
        if separator in assignment or assignment in separator:
            raise DefinitionError(
                "extract.separator and extract.assignment must not contain one another."
            )
        return Extraction(kind=kind, separator=separator, assignment=assignment)
    raise DefinitionError("extract.kind must be delimited or key_value.")


def _field_mapping(value: object, label: str) -> FieldMapping:
    obj = _object(
        value,
        label,
        required=frozenset({"source", "target", "type"}),
        optional=frozenset({"required", "values", "allowed"}),
    )
    source = _source(obj["source"], f"{label}.source")
    target = obj["target"]
    if not isinstance(target, str) or target not in _TARGET_TYPES:
        raise DefinitionError(f"{label}.target is not a supported normalized field.")
    kind = obj["type"]
    if not isinstance(kind, str) or kind not in _TARGET_TYPES[target]:
        raise DefinitionError(
            f"{label}.type is incompatible with its normalized target."
        )
    required = obj.get("required", False)
    if type(required) is not bool:
        raise DefinitionError(f"{label}.required must be a boolean.")

    allowed: tuple[str, ...] = ()
    if kind == "enum":
        allowed = tuple(
            _text(entry, f"{label}.allowed entry", 256)
            for entry in _items(obj.get("allowed"), f"{label}.allowed", 1, 128)
        )
        if len(set(allowed)) != len(allowed):
            raise DefinitionError(f"{label}.allowed contains a duplicate value.")
    elif "allowed" in obj:
        raise DefinitionError(f"{label}.allowed requires type enum.")

    values: dict[str, str] = {}
    if "values" in obj:
        if kind not in {"string", "enum", "boolean"}:
            raise DefinitionError(
                f"{label}.values requires type string, enum, or boolean."
            )
        entries = obj["values"]
        if not isinstance(entries, dict) or len(entries) > 128:
            raise DefinitionError(
                f"{label}.values must be an object with up to 128 entries."
            )
        normalized = set(allowed) if kind == "enum" else {"true", "false"}
        for key, value in entries.items():
            source_value = _text(key, f"{label}.values key", 256)
            target_value = _text(value, f"{label}.values value", 256)
            if kind != "string" and target_value not in normalized:
                raise DefinitionError(
                    f"{label}.values contains an unsupported output value."
                )
            values[source_value] = target_value
    return FieldMapping(
        source, target, kind, required, MappingProxyType(values), allowed
    )


def _native(root: dict) -> tuple[Extraction, bool]:
    obj = _object(
        root["extract"],
        "extract",
        required=frozenset({"kind", "delimiter", "fields", "headers"}),
    )
    if obj["kind"] != "csv" or obj["delimiter"] not in DELIMITERS:
        raise DefinitionError(
            "Schema v2 requires csv extraction with comma, tab or pipe."
        )
    fields = tuple(
        _source(name, "extract.fields")
        for name in _items(obj["fields"], "fields", 2, MAX_FIELDS)
    )
    headers = tuple(_items(obj["headers"], "headers", 0, MAX_FIELDS))
    if len(set(fields)) != len(fields) or (
        headers and (len(headers) != len(fields) or not valid_headers(headers))
    ):
        raise DefinitionError(
            "Expected distinct fields and matching unique header names."
        )
    mode = _object(root["detect"], "detect", required=frozenset({"mode"}))["mode"]
    if mode not in ("explicit", "flow"):
        raise DefinitionError("Choose explicit or flow detection.")
    return Extraction(
        "csv", obj["delimiter"], fields, headers=headers
    ), mode == "explicit"


def _validate(value: object) -> ParserDefinition:
    root = _object(value, "Definition", required=_ROOT_KEYS)
    schema_version = root["schema_version"]
    if type(schema_version) is not int or schema_version not in (1, 2):
        raise DefinitionError("Unsupported schema_version. Use version 1 or 2.")
    parser_id = root["parser_id"]
    if not isinstance(parser_id, str) or _PARSER_ID.fullmatch(parser_id) is None:
        raise DefinitionError(
            "parser_id must start with a lowercase ASCII letter and contain up to 64 lowercase ASCII letters, digits, hyphens, or underscores."
        )
    if parser_id == "auto":
        raise DefinitionError("The auto parser identifier is reserved.")
    if schema_version == 2:
        extraction, explicit = _native(root)
        prefix, contains = "", ()
    else:
        explicit = False
        detection = _object(
            root["detect"],
            "detect",
            required=frozenset({"prefix"}),
            optional=frozenset({"contains"}),
        )
        prefix = _text(detection["prefix"], "detect.prefix", 128, literal=True)
        contains = tuple(
            _text(entry, "detect.contains entry", 128, literal=True)
            for entry in _items(detection.get("contains", []), "detect.contains", 0, 8)
        )
        extraction = _extraction(root["extract"])
    event = _object(
        root["event"],
        "event",
        required=frozenset({"category", "event_type", "source_type"}),
    )
    mappings = tuple(
        _field_mapping(mapping, f"mappings[{index}]")
        for index, mapping in enumerate(
            _items(root["mappings"], "mappings", 0, MAX_FIELDS)
        )
    )
    sources = {mapping.source for mapping in mappings}
    if len(sources) != len(mappings) or len(
        {mapping.target for mapping in mappings}
    ) != len(mappings):
        raise DefinitionError(
            "Each source field and normalized target may appear in only one mapping."
        )
    if schema_version == 2:
        if not mappings or not all(m.required for m in mappings):
            raise DefinitionError(
                "Schema v2 requires at least one mapping and all mapped fields are required."
            )
        if not explicit and not FLOW_TARGETS <= {m.target for m in mappings}:
            raise DefinitionError(
                "Automatic flow detection requires two IPs, two ports and a protocol."
            )
    if extraction.fields and sources - set(extraction.fields):
        raise DefinitionError(
            "Delimited mappings must reference source fields declared in extract.fields."
        )

    return ParserDefinition(
        parser_id=parser_id,
        schema_version=schema_version,
        explicit_only=explicit,
        version=_text(root["version"], "version", 64),
        name=_text(root["name"], "name", 128),
        description=_text(root["description"], "description", 1024),
        prefix=prefix,
        contains=contains,
        extraction=extraction,
        mappings=mappings,
        category=_text(event["category"], "event.category", 128),
        event_type=_text(event["event_type"], "event.event_type", 128),
        source_type=_text(event["source_type"], "event.source_type", 128),
    )


def load_definition(path: Path) -> ParserDefinition:
    """Load a bounded regular file and validate its versioned JSON definition."""
    return parse_definition(_read_file(path))


def parse_definition(payload: bytes) -> ParserDefinition:
    """Apply the same byte limit, JSON checks and schema to in-memory drafts."""
    if len(payload) > MAX_DEFINITION_BYTES:
        raise DefinitionError("Definition exceeds the 65536-byte limit.")
    try:
        value = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_nonstandard_number,
        )
    except DefinitionError:
        raise
    except (ValueError, RecursionError) as error:
        raise DefinitionError("Definition must contain valid UTF-8 JSON.") from error
    return _validate(value)
