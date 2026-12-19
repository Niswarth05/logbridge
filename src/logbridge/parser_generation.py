"""Build review-only versioned drafts from a trusted read-only sample snapshot."""

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from hashlib import sha256

from logbridge.mapping_evidence import ACTION_VALUES, OUTCOME_VALUES
from logbridge.mapping_validation import (
    Assignment,
    InvalidDraft,
    mapping_report,
    validate_mappings,
)
from logbridge.normalization import parse_network_protocol
from logbridge.parsers.definition import MAX_FIELDS, ParserDefinition, parse_definition
from logbridge.parsers.registry import PARSERS, ParserRegistry
from logbridge.records import record_body
from logbridge.tabular import PositionSchema, columns
from logbridge.unknown_analysis import column_values

_TYPES = {
    "source_ip": "ip",
    "destination_ip": "ip",
    "source_port": "port",
    "destination_port": "port",
    "http_status": "integer",
    "original_timestamp": "timestamp",
}
_ENUMS = {
    "action": ACTION_VALUES,
    "outcome": OUTCOME_VALUES,
    "network_protocol": {
        name: parse_network_protocol(name) for name in ("TCP", "UDP", "ICMP", "ICMPV6")
    },
}
# User-supplied format markers must look like named format tags, not arbitrary values.
_MARKER = re.compile(
    r"[A-Z]{2,24}[-_](?:FW|FIREWALL|AUTH|GATEWAY|WEB|AUDIT|LOG|NET|VPN|SEC)"
)
_VERSION = re.compile(
    r"[0-9]+(?:\.[0-9]+){0,2}(?:[-+][A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?"
)


class GenerationError(InvalidDraft):
    """A safe diagnostic for a draft that cannot be represented or tested."""

    def __init__(self, code: str, message: str, position: int | None = None):
        super().__init__(message)
        self.code = code
        self.position = position


@dataclass(frozen=True, slots=True)
class ParserSettings:
    """Explicit user classification, identity and reviewed literal conditions."""

    parser_id: str
    name: str
    version: str
    category: str
    event_type: str
    source_type: str
    prefix: str
    contains: tuple[str, ...]
    confirm_metadata: bool
    confirm_detection: bool
    positional: PositionSchema | None = None


@dataclass(frozen=True, slots=True)
class GeneratedParser:
    """A validated draft and the exact export bytes, never registered."""

    group_id: str
    revision: str
    definition: ParserDefinition
    payload: bytes
    warnings: list[dict]
    mappings: tuple[Assignment, ...]

    @property
    def digest(self) -> str:
        return sha256(self.payload).hexdigest()


def detection_options(report: dict) -> dict:
    """Offer only structural key boundaries. Never disclose positional values."""
    fields = report["fields"]
    separator = report.get("delimiter")
    result = {
        "layout": report["layout"],
        "delimiter": separator,
        "prefix": None,
        "contains": [],
        "support": report["distinct_samples"],
        "problem": None,
    }
    if (
        report["status"] != "inferred"
        or not separator
        or report["distinct_samples"] < 2
    ):
        result["problem"] = (
            "Detection needs a consistent separator and at least two distinct records."
        )
        return result
    first = fields[0].get("key")
    if first:
        if len(first) < 2 or sum(len(f["key"]) >= 2 for f in fields) < 3:
            result["problem"] = (
                "Detection needs three distinct, descriptive key names or a reviewed format marker."
            )
            return result
        result["prefix"] = first + "="
    elif not fields[0].get("stable") or fields[0]["types"] != {
        "text": report["distinct_samples"]
    }:
        result["problem"] = (
            "No stable leading format marker. A variable value cannot be used as a prefix."
        )
        return result
    result["contains"] = [
        separator + f["key"] + "="
        for f in fields[1:]
        if "key" in f and len(f["key"]) >= 2
    ]
    return result


def _detection(
    report: dict, settings: ParserSettings, columns: list[tuple[str, ...]]
) -> dict:
    options = detection_options(report)
    if options["problem"]:
        raise GenerationError("insufficient_detection", options["problem"])
    prefix = settings.prefix
    contains = settings.contains
    if options["prefix"] is None:
        marker = columns[0][0]
        if not _MARKER.fullmatch(marker) or prefix != marker + options["delimiter"]:
            raise GenerationError(
                "unsafe_detection",
                "Supply the exact stable format tag with its separator, such as SYN-FW|. Other positional values are excluded.",
            )
    elif prefix != options["prefix"] or len(contains) < 2:
        raise GenerationError(
            "unsafe_detection",
            "Require the first key and at least two additional key boundaries.",
        )
    if (
        len(contains) > 8
        or len(set(contains)) != len(contains)
        or not set(contains) <= set(options["contains"])
    ):
        raise GenerationError(
            "unsafe_detection",
            "Choose up to eight distinct observed key boundaries without values.",
        )
    return {"prefix": prefix, "contains": sorted(contains)}


def _mapping(
    item: Assignment, source: str, values: set[str], epoch_unit: str | None
) -> dict:
    target = item.target
    mapping = {"source": source, "target": target, "required": True}
    if target == "original_timestamp":
        if any(value.startswith("[") for value in values):
            raise GenerationError(
                "unsupported_timestamp",
                "Version 1 requires an ISO timestamp. Bracketed access-log timestamps cannot be converted.",
                item.position,
            )
        mapping["target"] = "timestamp"
        if epoch_unit:
            return {**mapping, "type": epoch_unit}
    if target in _TYPES:
        return {**mapping, "type": _TYPES[target]}
    if target not in _ENUMS:
        raise GenerationError(
            "unsupported_target",
            "Version 1 cannot express this assignment.",
            item.position,
        )
    vocab = _ENUMS[target]
    # Include known upper/lower spellings and only checked mixed-case variants.
    spellings = set(vocab) | {key.lower() for key in vocab} | values
    if any(value.upper() not in vocab for value in spellings):
        raise GenerationError(
            "invalid_translation",
            "No approved translation for this field.",
            item.position,
        )
    return {
        **mapping,
        "type": "enum",
        "allowed": sorted(set(vocab.values())),
        "values": {
            v: vocab[v.upper()] for v in sorted(spellings) if v != vocab[v.upper()]
        },
    }


def generate_parser(
    page: dict,
    group_id: str,
    revision: str,
    mappings: Sequence[Assignment],
    settings: ParserSettings,
    registry: ParserRegistry = PARSERS,
) -> GeneratedParser:
    """Revalidate every decision and check literal splitting before exporting JSON."""
    if group_id != page["group"]["group_id"] or revision != page["revision"]:
        raise GenerationError(
            "samples_changed", "Retained samples changed. Refresh the group."
        )
    if settings.confirm_metadata is not True or settings.confirm_detection is not True:
        raise GenerationError(
            "confirmation_required",
            "Confirm both event metadata and detection conditions.",
        )
    if (
        settings.parser_id in registry
        or settings.parser_id in PARSERS
        or settings.parser_id == "auto"
    ):
        raise GenerationError("parser_id_collision", "Choose an unused parser ID.")
    if not _VERSION.fullmatch(settings.version):
        raise GenerationError(
            "invalid_version", "Use a numeric version such as 1.0.0 or 1.0.0-beta.1."
        )
    schema = settings.positional
    validation = validate_mappings(page, mappings, schema)
    if not validation["valid"]:
        issue = validation["errors"][0]
        raise GenerationError(issue["code"], issue["message"], issue["position"])
    report = mapping_report(page, schema)
    rows = [
        columns(s["raw_record"], schema.delimiter)
        if schema
        else column_values(s["raw_record"])
        for s in page["samples"]
    ]
    ordered = tuple(sorted(mappings, key=lambda m: m.position))
    separator = report["delimiter"]
    keyed = report["layout"] == "key_value"
    names = [m.key if m.key and not schema else f"field_{m.position}" for m in ordered]
    if schema:
        if settings.prefix or settings.contains:
            raise GenerationError(
                "unsafe_detection", "Positional schemas cannot use literal conditions."
            )
        detect = {"mode": "flow" if schema.automatic else "explicit"}
        extract = {
            "kind": "csv",
            "delimiter": separator,
            "fields": names,
            "headers": list(schema.labels(len(names))),
        }
    else:
        detect = _detection(report, settings, rows)
        extract = (
            {"kind": "key_value", "separator": separator, "assignment": "="}
            if keyed
            else {"kind": "delimited", "delimiter": separator, "fields": names}
        )
        for sample, values in zip(page["samples"], rows, strict=True):
            line = record_body(sample["raw_record"])
            expected = [
                (m.key + "=" if m.key else "") + value
                for m, value in zip(ordered, values, strict=True)
            ]
            if line.split(separator, MAX_FIELDS) != expected:
                raise GenerationError(
                    "unsupported_extraction",
                    "Literal splitting would shift fields. Check embedded separators, quoting or repeated spaces.",
                )
    mapped = []
    for m in ordered:
        if m.target is None:
            continue
        if keyed and m.key is None:
            raise GenerationError(
                "unsupported_source",
                "A bare key-value marker cannot be mapped in version 1.",
                m.position,
            )
        mapped.append(
            _mapping(
                m,
                names[m.position],
                {row[m.position] for row in rows},
                report["fields"][m.position].get("epoch_unit"),
            )
        )

    if keyed:
        optional = page.get("optional_keys", ())
        for key in optional:
            boundary = key + "="
            if (
                detect["prefix"] == boundary
                or separator + boundary in detect["contains"]
            ):
                raise GenerationError(
                    "unsafe_detection",
                    "Remove optional keys from the detection conditions.",
                )
        for mapping in mapped:
            if mapping["source"] in optional:
                mapping["required"] = False
    data = {
        "schema_version": 2 if schema else 1,
        "parser_id": settings.parser_id,
        "name": settings.name,
        "version": settings.version,
        "description": "Generated from reviewed Parser Studio mappings.",
        "event": {
            "category": settings.category,
            "event_type": settings.event_type,
            "source_type": settings.source_type,
        },
        "detect": detect,
        "extract": extract,
        "mappings": mapped,
    }
    payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()
    return GeneratedParser(
        group_id,
        revision,
        parse_definition(payload),
        payload,
        validation["warnings"],
        ordered,
    )
