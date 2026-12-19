"""Run a validated draft on bounded evidence with value-free diagnostics by default."""

from ipaddress import ip_address

from logbridge.mapping_evidence import ACTION_VALUES, OUTCOME_VALUES
from logbridge.normalization import (
    normalize_epoch,
    normalize_iso_timestamp,
    parse_http_status,
    parse_network_protocol,
    parse_port,
)
from logbridge.parser_generation import GeneratedParser, GenerationError
from logbridge.parsers import ParseError
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.registry import PARSERS, ParserRegistry
from logbridge.records import record_body
from logbridge.tabular import columns
from logbridge.unknown_analysis import column_values

# Small, packaged negative controls, including one example per built-in format.
DETECTION_CONTROLS = (
    "[UFW BLOCK] SRC=192.0.2.4 DST=198.51.100.1 PROTO=UDP SPT=5000 DPT=53",
    "sshd[123]: Accepted publickey for example from 192.0.2.4 port 5000 ssh2",
    '192.0.2.25 - - [05/Dec/2026:16:04:56 +0530] "GET / HTTP/1.1" 200 5 "-" "Synthetic"',
    "SRC=192.0.2.1 DST=192.0.2.2 PROTO=TCP",
    "SYSTEM|test|123",
    "PORT=80 STATUS=200 DEVICE=test",
)

_CONVERT = {
    "source_ip": ip_address,
    "destination_ip": ip_address,
    "source_port": parse_port,
    "destination_port": parse_port,
    "network_protocol": parse_network_protocol,
    "http_status": parse_http_status,
    "action": lambda value: ACTION_VALUES[value.upper()],
    "outcome": lambda value: OUTCOME_VALUES[value.upper()],
}


def _differences(draft, raw, event) -> list[str]:
    """Compare against tokenizer positions independently of generated extraction."""
    extraction = draft.definition.extraction
    values = (
        columns(raw, extraction.delimiter)
        if extraction.kind == "csv"
        else column_values(raw)
    )
    errors = []
    for item in draft.mappings:
        target = item.target
        if target is None:
            continue
        value = values[item.position]
        if target == "original_timestamp":
            if event.original_timestamp != value:
                errors.append(target)
            kind = next(
                m.type for m in draft.definition.mappings if m.target == "timestamp"
            )
            expected = (
                normalize_iso_timestamp(value)[0]
                if kind == "timestamp"
                else normalize_epoch(value, kind)
            )
            if event.normalized_timestamp != expected:
                errors.append("normalized_timestamp")
        elif getattr(event, target) != _CONVERT[target](value):
            errors.append(target)
    if event.raw_log != raw:
        errors.append("raw_log")
    return errors


def run_parser_tests(
    draft: GeneratedParser,
    page: dict,
    unrelated: list[str],
    *,
    preview_index: int | None = None,
    registry: ParserRegistry = PARSERS,
) -> dict:
    """Execute the real parser and reveal only the expressly requested event."""
    if (
        draft.group_id != page["group"]["group_id"]
        or draft.revision != page["revision"]
    ):
        raise GenerationError(
            "samples_changed", "Retained samples changed. Refresh the group."
        )
    parser = DeclarativeParser(draft.definition)
    others = [factory() for factory in registry.values()]
    records = [s["raw_record"] for s in page["samples"]]
    if preview_index is not None and not 0 <= preview_index < len(records):
        raise GenerationError(
            "invalid_preview", "Choose a retained sample in this group."
        )
    result = {
        "total": len(records),
        "distinct": len({record_body(r) for r in records}),
        "parsed": 0,
        "detection_misses": 0,
        "parse_failures": 0,
        "field_mismatches": 0,
        "warning_count": 0,
        "unmapped_fields": 0,
        "unmapped_tokens": 0,
        "unmapped_sources": [
            item.key or f"Position {item.position}"
            for item in draft.mappings
            if item.target is None
        ],
        "samples": [],
    }
    if draft.definition.schema_version == 2:
        result["selection"] = "explicit" if draft.definition.explicit_only else "flow"
    collisions = set()
    for i, raw in enumerate(records):
        row = {
            "index": i,
            "warnings": [],
            "mismatches": [],
            "unmapped_fields": 0,
            "unmapped_tokens": 0,
        }
        result["samples"].append(row)
        if not draft.definition.explicit_only and not parser.detect(raw):
            result["detection_misses"] += 1
            row["status"] = "detection_miss"
            continue
        if not draft.definition.explicit_only:
            collisions.update(p.parser_id for p in others if p.detect(raw))
        try:
            event = parser.parse(raw)
        except ParseError as error:
            result["parse_failures"] += 1
            row.update(status="parse_failure", message=str(error))
            continue
        differences = _differences(draft, raw, event)
        row.update(
            status="mismatch" if differences else "parsed",
            mismatches=differences,
            warnings=list(event.validation_warnings),
            unmapped_fields=len(event.unmapped_fields),
            unmapped_tokens=len(event.unmapped_tokens),
        )
        result["parsed"] += 1
        result["field_mismatches"] += len(differences)
        result["warning_count"] += len(event.validation_warnings)
        for key in ("unmapped_fields", "unmapped_tokens"):
            result[key] += row[key]
        if i == preview_index:
            result["preview"] = event.to_dict()

    controls = DETECTION_CONTROLS + tuple(unrelated[:32])
    matches = [raw for raw in controls if parser.detect(raw)]
    for raw in matches:
        collisions.update(p.parser_id for p in others if p.detect(raw))
    result.update(
        synthetic_checked=len(DETECTION_CONTROLS),
        other_groups_checked=len(controls) - len(DETECTION_CONTROLS),
        potential_false_positives=len(matches),
        parser_collisions=sorted(collisions),
    )
    result["passed"] = result["parsed"] == len(records) and not (
        result["field_mismatches"] or matches or collisions
    )
    return result
