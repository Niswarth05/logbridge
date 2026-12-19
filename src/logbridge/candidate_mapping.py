"""Explain candidate fields using only aggregate evidence from structural analysis."""

from collections import Counter
from collections.abc import Mapping

from logbridge.fingerprint import SEPARATORS
from logbridge.mapping_evidence import EVIDENCE_VERSION, TIME_BUCKETS
from logbridge.parsers.definition import MAX_FIELDS
from logbridge.unknown_storage import MAX_SAMPLES_PER_GROUP

_TARGETS = {
    "SRC": "source_ip",
    "SRC_IP": "source_ip",
    "SOURCE_IP": "source_ip",
    "DST": "destination_ip",
    "DST_IP": "destination_ip",
    "DESTINATION_IP": "destination_ip",
}
_ADVANCED = {
    "source_port": ("SPT", "SPORT", "SRC_PORT", "SOURCE_PORT"),
    "destination_port": ("DPT", "DPORT", "DST_PORT", "DESTINATION_PORT"),
    "network_protocol": ("PROTO", "PROTOCOL", "NETWORK_PROTOCOL"),
    "action": ("ACTION", "ACT", "FIREWALL_ACTION"),
    "outcome": ("AUTH_OUTCOME", "AUTH_RESULT", "AUTHENTICATION_OUTCOME"),
    "http_status": ("HTTP_STATUS", "HTTP_STATUS_CODE", "HTTP_RESPONSE_STATUS"),
    "original_timestamp": ("TIMESTAMP", "EVENT_TIMESTAMP", "EVENT_TIME"),
}
_ADVANCED_TARGETS = {
    alias: target for target, aliases in _ADVANCED.items() for alias in aliases
}
_CHECKS = {
    "source_port": ("integer", "valid_port"),
    "destination_port": ("integer", "valid_port"),
    "network_protocol": ("text", "recognized_protocol"),
    "action": ("text", "recognized_action"),
    "outcome": ("text", "recognized_authentication"),
    "http_status": ("integer", "valid_http_status"),
}
_AMBIGUOUS = {"PORT", "RESULT", "STATUS", "OUTCOME", "CODE", "RESPONSE"}
_GENERIC = {"PEER", "REMOTE", "HOST", "ADDRESS", "IP"}
_GROUP_FAILURES = ("insufficient_evidence", "ambiguous_layout", "conflicting_layouts")
_REASONS = {
    "insufficient_evidence": "Distinct-sample evidence is incomplete or inconsistent.",
    "ambiguous_layout": "The input fields cannot be aligned unambiguously.",
    "conflicting_layouts": "The samples disagree on the layout.",
    "unlabeled_position": "Position alone cannot establish an endpoint role.",
    "conflicting_label": "The label names both endpoint roles.",
    "ambiguous_role": "The label does not establish endpoint direction.",
    "unsupported_key": "The key is outside the approved address vocabulary.",
    "incompatible_type": "Every value must be a valid IP address in the selected layout.",
    "target_collision": "Multiple compatible inputs claim the same target.",
}
_RATIONALES = {
    "source_port": "Explicit source port with valid decimal ports in every sample.",
    "destination_port": "Explicit destination port with valid decimal ports in every sample.",
    "network_protocol": "Explicit protocol label with recognized network protocol names.",
    "action": "Explicit action label with supported firewall verdicts.",
    "outcome": "Authentication-specific label with recognized success or failure evidence.",
    "http_status": "HTTP-specific label with three-digit response codes from 100 through 599.",
    "original_timestamp": "Explicit time label with valid calendar dates and times.",
    "source_ip": "Explicit source label with IP addresses in every distinct sample.",
    "destination_ip": "Explicit destination label with IP addresses in every distinct sample.",
}


_INCOMPATIBLE = {
    "source_port": "Every source port must be one to five ASCII digits in the range 0 through 65535.",
    "destination_port": "Every destination port must be one to five ASCII digits in the range 0 through 65535.",
    "network_protocol": "At least one value is outside the supported protocol vocabulary.",
    "action": "At least one value lacks an approved firewall action translation.",
    "outcome": "At least one value lacks a recognized authentication result.",
    "http_status": "Every HTTP status must be three ASCII digits from 100 through 599.",
    "original_timestamp": "A complete valid date and time is required. Numeric epochs are not inferred.",
}

MAPPING_TARGETS = ("source_ip", "destination_ip", *_ADVANCED)


def _count(value: object) -> int | None:
    # bool and float compare equal to some integers but are invalid evidence.
    if type(value) is int and 0 <= value <= MAX_SAMPLES_PER_GROUP:
        return value
    return None


def _aligned_fields(value: object) -> list[Mapping] | None:
    """Require a complete set of unique positions, independent of input order."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_FIELDS:
        return None
    positions = {}
    for field in value:
        if not isinstance(field, Mapping):
            return None
        position = field.get("position")
        if type(position) is not int or not 0 <= position < len(value):
            return None
        if position in positions:
            return None
        if "key" in field:
            key = field["key"]
            if not isinstance(key, str) or not 1 <= len(key) <= 64:
                return None
        positions[position] = field
    return [positions[i] for i in range(len(value))]


def _group_problem(
    analysis: Mapping[str, object],
    fields: list[Mapping] | None,
    distinct: int | None,
    duplicates: int | None,
) -> str | None:
    status = analysis.get("status")
    if status in _GROUP_FAILURES:
        return status
    if (
        status != "inferred"
        or distinct is None
        or distinct < 2
        or duplicates is None
        or distinct + duplicates > MAX_SAMPLES_PER_GROUP
        or _count(analysis.get("retained_samples")) != distinct + duplicates
        or _count(analysis.get("layout_support")) != distinct
    ):
        return "insufficient_evidence"
    if fields is None:
        return "ambiguous_layout"
    # A single key needs no separator. More than one separator cannot align.
    delimiters = analysis.get("delimiter_support")
    delimiter = analysis.get("delimiter")
    if len(fields) == 1:
        if delimiter is not None or delimiters != {}:
            return "ambiguous_layout"
    elif (
        not isinstance(delimiter, str)
        or len(delimiter) != 1
        or delimiter not in SEPARATORS
        or not isinstance(delimiters, Mapping)
        or len(delimiters) != 1
        or _count(delimiters.get(delimiter)) != distinct
    ):
        return "ambiguous_layout"
    keys = [f["key"] for f in fields if "key" in f]
    if analysis.get("layout") == "positional":
        if not keys:
            return "unlabeled_position"
        if (
            len(keys) != len(fields)
            or len(set(keys)) != len(keys)
            or not isinstance(analysis.get("key_support"), Mapping)
            or analysis["key_support"].keys() != set(keys)
        ):
            return "ambiguous_layout"
        return None
    if analysis.get("layout") == "delimited":
        return "ambiguous_layout" if keys else "unlabeled_position"
    if (
        analysis.get("layout") != "key_value"
        or analysis.get("assignment") != "="
        or not keys
        or len(keys) != len(set(keys))
        or any("key" not in f for f in fields[1:])
    ):
        return "ambiguous_layout"
    support = analysis.get("key_support")
    if not isinstance(support, Mapping) or support.keys() != set(keys):
        return "insufficient_evidence"
    return None


def _label_decision(label: str, advanced: bool) -> str:
    if label in _TARGETS:
        return _TARGETS[label]
    if advanced and label in _ADVANCED_TARGETS:
        return _ADVANCED_TARGETS[label]
    # Whole components can veto a contradictory label, never authorize one.
    parts = set(label.replace("-", "_").replace(".", "_").split("_"))
    source = {"SRC", "SOURCE"}
    destination = {"DST", "DESTINATION"}
    if advanced:
        source.update(("SPT", "SPORT"))
        destination.update(("DPT", "DPORT"))
        if "HTTP" in parts and parts & {"AUTH", "AUTHENTICATION"}:
            return "conflicting_label"
    if parts & source and parts & destination:
        return "conflicting_label"
    if label in _GENERIC or (advanced and label in _AMBIGUOUS):
        return "ambiguous_role"
    return "unsupported_key"


def _timestamp_decision(
    validation: Mapping, support: int, distinct_values: int
) -> tuple[str, dict]:
    counts = {}
    for name in TIME_BUCKETS:
        count = _count(validation.get(name))
        if count is None:
            return "insufficient_evidence", {}
        counts[name] = count
    if (
        sum(counts.values()) != support
        or sum(bool(c) for c in counts.values()) > distinct_values
    ):
        return "insufficient_evidence", {}
    if counts["missing_year"] or counts["invalid_timestamp"]:
        return "incompatible_type", counts
    counts["normalized_timestamp_eligible"] = counts["without_timezone"] == 0
    return "original_timestamp", counts


def _evaluate(
    field: Mapping,
    key_support: Mapping,
    distinct: int,
    advanced: bool,
    positional: bool,
) -> tuple[str, dict]:
    """Return one eligible target or rejection code and safe aggregate counts."""
    key = field.get("key")
    if key is None:
        return "unlabeled_position", {}
    if (
        _count(field.get("support")) != distinct
        or _count(key_support.get(key)) != distinct
    ):
        return "insufficient_evidence", {}

    label = key.replace(" ", "_") if positional else key
    target = _label_decision(label.upper() if label.isascii() else "", advanced)
    if target not in _RATIONALES:
        return target, {}
    return target_compatibility(field, target, distinct, advanced=advanced)


def target_compatibility(
    field: Mapping, target: str, distinct: int, *, advanced: bool = True
) -> tuple[str, dict]:
    """Check a chosen role against aggregate values independently of the label."""
    if target not in MAPPING_TARGETS:
        raise ValueError("Unsupported mapping target.")
    if distinct < 2 or _count(field.get("support")) != distinct:
        return "insufficient_evidence", {}
    types = field.get("types")
    if (
        not isinstance(types, Mapping)
        or not 1 <= len(types) <= distinct
        or not all(_count(n) for n in types.values())
        or sum(types.values()) != distinct
    ):
        return "insufficient_evidence", {}
    values = _count(field.get("distinct_values"))
    if (
        values is None
        or not len(types) <= values <= distinct
        or field.get("stable") is not (values == 1)
    ):
        return "insufficient_evidence", {}
    if target in ("source_ip", "destination_ip"):
        if not types.keys() <= {"ipv4", "ipv6"}:
            return "incompatible_type", {}
        return target, {"valid_ip": distinct} if advanced else {}

    validation = field.get("validation")
    if not isinstance(validation, Mapping):
        return "insufficient_evidence", {}
    if target == "original_timestamp":
        if types != {"timestamp": distinct}:
            return "incompatible_type", {}
        return _timestamp_decision(validation, distinct, values)

    kind, metric = _CHECKS[target]
    count = _count(validation.get(metric))
    if count is None or count > types.get(kind, 0):
        return "insufficient_evidence", {}
    if values == 1 and count not in (0, distinct):
        return "insufficient_evidence", {}
    if count != distinct:
        return "incompatible_type", {metric: count}
    return target, {metric: count}


def incompatible_message(target: str | None) -> str:
    """Describe the failed value requirement without disclosing any values."""
    return _INCOMPATIBLE.get(target, _REASONS["incompatible_type"])


def _rejection_text(reason: str, item: dict, advanced: bool) -> str:
    if advanced:
        if reason == "unlabeled_position":
            return "Position alone cannot establish a field role."
        if reason == "unsupported_key":
            return "The key is outside the approved field vocabulary."
        if reason == "conflicting_label":
            return "The label names conflicting field roles."
        if reason == "ambiguous_role":
            return "The label lacks a specific role or context."
        if reason == "incompatible_type":
            if item.get("evidence", {}).get("missing_year"):
                return "At least one timestamp lacks a year, so the date cannot be validated."
            target = _ADVANCED_TARGETS.get(item["key"].upper().replace(" ", "_"))
            return incompatible_message(target)
    return _REASONS[reason]


def suggest_mappings(analysis: Mapping[str, object]) -> dict[str, object]:
    """Return review-only suggestions. Never forward source values or analyzer prose."""
    if not isinstance(analysis, Mapping):
        analysis = {}
    distinct = _count(analysis.get("distinct_samples"))
    duplicates = _count(analysis.get("duplicate_samples"))
    fields = _aligned_fields(analysis.get("fields"))
    problem = _group_problem(analysis, fields, distinct, duplicates)
    advanced = "evidence_version" in analysis
    if advanced and _count(analysis["evidence_version"]) != EVIDENCE_VERSION:
        problem = "insufficient_evidence"
    status = analysis.get("status")
    suggested = []
    unresolved = []
    report = {
        "mapping_version": 2 if advanced else 1,
        "analysis_status": status if status in ("inferred", *_GROUP_FAILURES) else None,
        "distinct_samples": distinct,
        "duplicate_samples": duplicates,
        "suggested": suggested,
        "unresolved": unresolved,
        "warnings": [problem] if problem else [],
    }
    if fields is None:
        return report

    # First qualify every input. Only compatible, fully supported claims compete.
    if problem:
        decisions = [(problem, {})] * len(fields)
    else:
        key_support = analysis["key_support"]
        assert distinct is not None and isinstance(key_support, Mapping)
        decisions = [
            _evaluate(
                field,
                key_support,
                distinct,
                advanced,
                analysis.get("layout") == "positional",
            )
            for field in fields
        ]
    claims = Counter(decision for decision, _ in decisions)

    # Resolve all claims before publishing any candidate. Copy only allowed evidence.
    for field, (decision, evidence) in zip(fields, decisions, strict=True):
        item = {"position": field["position"], "support": _count(field.get("support"))}
        if "key" in field:
            item["key"] = field["key"]
        if evidence:
            item["evidence"] = evidence
        if decision in _RATIONALES:
            if claims[decision] == 1:
                rationale = _RATIONALES[decision]
                if decision == "original_timestamp":
                    if evidence["normalized_timestamp_eligible"]:
                        rationale += " Every sample identifies a UTC instant."
                    else:
                        rationale += " At least one sample lacks a time zone, so only the original text qualifies."
                suggested.append(
                    {
                        **item,
                        "target": decision,
                        "types": dict(sorted(field["types"].items())),
                        "rationale": rationale,
                    }
                )
                continue
            item["contested_target"] = decision
            decision = "target_collision"
        unresolved.append(
            {
                **item,
                "reason": decision,
                "rationale": _rejection_text(decision, item, advanced),
            }
        )
    return report
