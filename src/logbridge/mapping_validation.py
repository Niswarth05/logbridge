"""Validate a transient draft against one trusted retained-sample snapshot."""

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from logbridge.candidate_mapping import (
    MAPPING_TARGETS,
    incompatible_message,
    suggest_mappings,
    target_compatibility,
)
from logbridge.parsers import ParseError
from logbridge.tabular import FLOW_TARGETS, PositionSchema
from logbridge.unknown_analysis import analyze_page, positional_report

_INVALID_VALUES = {
    "source_port": "invalid_port",
    "destination_port": "invalid_port",
    "network_protocol": "unsupported_protocol",
    "action": "unsupported_action",
    "outcome": "unsupported_outcome",
    "http_status": "invalid_http_status",
    "original_timestamp": "invalid_timestamp",
}


@dataclass(frozen=True, slots=True)
class Assignment:
    """Identify a source by its exact position and key, including bare positions."""

    position: int
    key: str | None
    target: str | None


class InvalidDraft(ValueError):
    """An invalid source list or unrecognized target, safe for the API to reject."""


def mapping_report(page: dict, schema: PositionSchema | None) -> dict:
    """Choose the legacy analyzer unless a column schema was expressly supplied."""
    if schema is None:
        return analyze_page(page, mapping_evidence=True)
    try:
        return positional_report(page, schema)
    except ParseError as error:
        raise InvalidDraft(str(error)) from error


def validate_mappings(
    page: dict, mappings: Sequence[Assignment], schema: PositionSchema | None = None
) -> dict:
    """Check every supplied decision without generating events or changing storage."""
    report = mapping_report(page, schema)
    fields = report["fields"]
    by_position = {m.position: m for m in mappings}
    if len(by_position) != len(mappings) or set(by_position) != set(range(len(fields))):
        raise InvalidDraft("Supply each current source position exactly once.")
    for field in fields:
        assignment = by_position[field["position"]]
        if assignment.key != field.get("key"):
            raise InvalidDraft(
                "Source fields changed. Refresh the group and review the draft."
            )
        if assignment.target is not None and assignment.target not in MAPPING_TARGETS:
            raise InvalidDraft("Select a supported mapping target.")

    proposed = {
        item["position"]: item["target"]
        for item in suggest_mappings(report)["suggested"]
    }
    claims = Counter(m.target for m in mappings if m.target is not None)
    errors = []
    warnings = []
    decisions = []
    aligned = (
        report["status"] == "inferred"
        and report["layout_support"] == report["distinct_samples"]
    )
    if not aligned:
        errors.append(
            {
                "code": "insufficient_evidence",
                "position": None,
                "message": "A consistent layout with at least two distinct samples is required.",
            }
        )
    elif not claims:
        errors.append(
            {
                "code": "empty_mapping",
                "position": None,
                "message": "Assign at least one field to validate a draft.",
            }
        )

    if schema and schema.automatic and not FLOW_TARGETS.issubset(claims):
        errors.append(
            {
                "code": "weak_detection",
                "position": None,
                "message": "Automatic selection requires both addresses, both ports and a protocol. Use explicit selection or map all five.",
            }
        )

    for field in fields:
        position = field["position"]
        target = by_position[position].target
        suggestion = proposed.get(position)
        if target is None:
            decision = "unmapped"
        elif target == suggestion:
            decision = "accepted"
        elif suggestion is None:
            decision = "manual"
        else:
            decision = "overridden"

        row_errors = []
        row_warnings = []
        if target is not None:
            if claims[target] > 1:
                row_errors.append(
                    {
                        "code": "duplicate_target",
                        "message": f"Only one field can map to {target}.",
                    }
                )
            result, evidence = target_compatibility(
                field, target, report["distinct_samples"]
            )
            if not aligned or result == "insufficient_evidence":
                row_errors.append(
                    {
                        "code": "insufficient_evidence",
                        "message": "Collect more distinct, aligned samples.",
                    }
                )
            elif result != target:
                row_errors.append(
                    {
                        "code": _INVALID_VALUES.get(target, "incompatible_type"),
                        "message": incompatible_message(target),
                    }
                )
            elif target == "original_timestamp":
                if evidence.get("without_timezone"):
                    row_warnings.append(
                        {
                            "code": "missing_timezone",
                            "message": "Some timestamps lack a time zone. Keep the original text. UTC normalization is unavailable for those samples.",
                        }
                    )
                if evidence.get("unknown_local_offset"):
                    row_warnings.append(
                        {
                            "code": "unknown_local_offset",
                            "message": "A UTC instant is available but the original local offset is unknown.",
                        }
                    )
        errors.extend({"position": position, **issue} for issue in row_errors)
        warnings.extend({"position": position, **issue} for issue in row_warnings)
        decisions.append(
            {
                "position": position,
                "key": field.get("key"),
                "target": target,
                "suggested_target": suggestion,
                "decision": decision,
                "errors": row_errors,
                "warnings": row_warnings,
            }
        )

    return {
        "group_id": report["group_id"],
        "revision": page["revision"],
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "fields": decisions,
    }
