"""Offline structural observations across distinct retained record bodies."""

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from logbridge.field_aliases import EPOCH_KEYS, ZEEK, canonical
from logbridge.fingerprint import FINGERPRINT_VERSION, SEPARATORS, iter_tokens
from logbridge.mapping_evidence import EVIDENCE_VERSION, valid_epochs, validation_counts
from logbridge.parsers import ParseError
from logbridge.parsers.definition import MAX_FIELDS
from logbridge.records import record_body
from logbridge.tabular import DELIMITERS, PositionSchema, columns, valid_headers
from logbridge.unknown_storage import MAX_SAMPLES_PER_GROUP, inspect_unknown

_MAX_LITERAL_LENGTH = 64


@dataclass(frozen=True, slots=True)
class _Field:
    key: str | None = None
    kind: str = "empty"
    value: str = ""


@dataclass(frozen=True, slots=True)
class _Row:
    fields: tuple[_Field, ...]
    delimiters: frozenset[str]
    problem: str | None = None

    @property
    def keys(self) -> tuple[str | None, ...]:
        return tuple(field.key for field in self.fields)


def _value_type(shape: str, value: str) -> str:
    if shape == "ip":
        # The v1 lexer already validated this literal with ip_address.
        return "ipv6" if ":" in value else "ipv4"
    if shape == "number" and value.lstrip("+-").isdigit():
        return "integer"
    if shape.startswith("quoted:"):
        return "quoted_text"
    return shape


def _row(body: str) -> _Row:
    fields = [_Field()]
    delimiters: set[str] = set()
    problem = None
    for shape, value in iter_tokens(body):
        field = fields[-1]
        if shape in SEPARATORS:
            delimiters.add(shape)
            if len(fields) == MAX_FIELDS:
                return _Row((), frozenset(), f"Record exceeds {MAX_FIELDS} positions.")
            fields.append(_Field())
        elif shape.startswith("unclosed:"):
            problem = "Unclosed quoted value."
        elif field.value:
            problem = "Adjacent values without a separator."
        elif shape.startswith("key:"):
            fields[-1] = _Field(key=value[:-1])
        else:
            fields[-1] = _Field(field.key, _value_type(shape, value), value)
    return _Row(tuple(fields), frozenset(delimiters), problem)


def column_values(raw_record: str) -> tuple[str, ...]:
    """Read v1 source values for internal checks on an already aligned group."""
    return tuple(field.value for field in _row(record_body(raw_record)).fields)


def _layout_problem(row: _Row) -> str | None:
    if row.problem:
        return row.problem
    if len(row.delimiters) > 1:
        return "Multiple competing field delimiters."
    keys = row.keys
    if any(keys):
        # A bare leading marker is common in the gateway and discovery samples.
        if None in keys[1:]:
            return "Mixed positional and key-value fields."
        if len(set(keys)) != len(keys):
            return "Repeated keys prevent a unique key layout."
    elif not row.delimiters:
        return "No field boundaries detected."
    elif row.delimiters == {" "} and all(
        f.kind in {"text", "empty"} for f in row.fields
    ):
        return "Whitespace between words alone is ambiguous."
    return None


def _epoch_evidence(field: dict, values: tuple[str, ...], unit: str) -> None:
    field["epoch_unit"] = unit
    field["validation"]["valid_epoch"] = valid_epochs(values, unit)


def _column(
    position: int, fields: tuple[_Field, ...], mapping_evidence: bool
) -> dict[str, object]:
    values = {field.value for field in fields}
    types = Counter(field.kind for field in fields)
    result: dict[str, object] = {
        "position": position,
        "support": len(fields),
        "types": dict(sorted(types.items())),
        "distinct_values": len(values),
    }
    if fields[0].key is not None:
        result["key"] = fields[0].key
    if len(fields) >= 2:
        result["stable"] = len(values) == 1
        if mapping_evidence:
            result["validation"] = validation_counts((f.kind, f.value) for f in fields)
            if unit := EPOCH_KEYS.get(canonical(fields[0].key or "")):
                _epoch_evidence(result, tuple(f.value for f in fields), unit)
        elif len(values) == 1:
            literal = fields[0].value
            if len(literal) <= _MAX_LITERAL_LENGTH:
                result["stable_literal"] = literal
            else:
                result["literal_omitted"] = True
    return result


def analyze_samples(
    records: Sequence[str], *, mapping_evidence: bool = False
) -> dict[str, object]:
    """Describe one bounded sample set, counting each distinct body just once."""
    if len(records) > MAX_SAMPLES_PER_GROUP:
        raise ValueError("Sample count exceeds the retention limit.")
    bodies = sorted({record_body(record) for record in records})
    rows = [_row(body) for body in bodies]
    count = len(rows)
    delimiters = Counter(d for row in rows for d in row.delimiters)
    keys = Counter(key for row in rows for key in set(row.keys) if key is not None)
    problems = sorted({issue for row in rows if (issue := _layout_problem(row))})
    signatures = {(row.delimiters, row.keys) for row in rows}
    report: dict[str, object] = {
        "retained_samples": len(records),
        "distinct_samples": count,
        "duplicate_samples": len(records) - count,
        "layout": None,
        "layout_support": 0,
        "delimiter_support": dict(sorted(delimiters.items())),
        "key_support": dict(sorted(keys.items())),
        "fields": [],
    }
    aligned = not problems and len(signatures) == 1
    if count < 2:
        status = "insufficient_evidence"
        problems.append("At least two distinct record bodies are required.")
    elif len(signatures) > 1:
        status = "conflicting_layouts"
        problems.append("Samples disagree on delimiters, positions or ordered keys.")
    elif problems:
        status = "ambiguous_layout"
    else:
        status = "inferred"
        keyed = any(rows[0].keys)
        report.update(
            layout="key_value" if keyed else "delimited",
            layout_support=count,
            delimiter=next(iter(rows[0].delimiters), None),
        )
        if keyed:
            report["assignment"] = "="

    if mapping_evidence:
        report["evidence_version"] = EVIDENCE_VERSION
    if aligned:
        columns = zip(*(row.fields for row in rows), strict=True)
        report["fields"] = [
            _column(i, fields, mapping_evidence) for i, fields in enumerate(columns)
        ]
    if problems:
        problems.insert(0, "No unambiguous layout.")
    return {**report, "status": status, "warnings": problems}


def analyze_group(
    path: Path, group_id: str, *, mapping_evidence: bool = False, native: bool = False
) -> dict[str, object] | None:
    """Analyze all retained samples in one read-only snapshot without publishing rows."""
    page = inspect_unknown(path, group_id, limit=MAX_SAMPLES_PER_GROUP)
    if page is None:
        return None
    if native:
        return {
            "group_id": group_id,
            "fingerprint_version": page["group"]["fingerprint_version"],
            **native_layouts([s["raw_record"] for s in page["samples"]]),
        }
    return analyze_page(page, mapping_evidence=mapping_evidence)


def analyze_page(page: dict, *, mapping_evidence: bool = False) -> dict[str, object]:
    """Analyze an already selected full group in the caller's snapshot."""
    group = page["group"]
    if group["fingerprint_version"] != FINGERPRINT_VERSION:
        raise ValueError("Unsupported fingerprint version.")
    if page["total"] != len(page["samples"]):
        raise ValueError("Sample count exceeds the retention limit.")
    analysis = analyze_samples(
        [sample["raw_record"] for sample in page["samples"]],
        mapping_evidence=mapping_evidence,
    )
    return {
        "group_id": group["group_id"],
        "fingerprint_version": group["fingerprint_version"],
        "occurrences": group["occurrences"],
        **analysis,
    }


def _decoded(value: str, key: str | None) -> _Field:
    """Classify one decoded cell without splitting embedded spaces or delimiters."""
    if not value:
        return _Field(key)
    token = next(iter_tokens(value))
    shape = (
        token[0]
        if token[1] == value and token[0] in {"timestamp", "number", "ip"}
        else "text"
    )
    return _Field(key, _value_type(shape, value), value)


def _native_rows(records: Sequence[str], delimiter: str) -> list[tuple[str, ...]]:
    if len(records) > MAX_SAMPLES_PER_GROUP:
        raise ValueError("Sample count exceeds the retention limit.")
    return [
        columns(body, delimiter) for body in sorted({record_body(r) for r in records})
    ]


def native_layouts(records: Sequence[str]) -> dict:
    """Inspect independent CSV dialects without inferring a header or changing v1."""
    if len(records) > MAX_SAMPLES_PER_GROUP:
        raise ValueError("Sample count exceeds the retention limit.")
    candidates = []
    issues = []
    for delimiter in DELIMITERS:
        if not any(delimiter in r for r in records):
            continue
        try:
            rows = _native_rows(records, delimiter)
        except ParseError as error:
            issues.append({"delimiter": delimiter, "message": str(error)})
            continue
        widths = Counter(len(row) for row in rows)
        if max(widths) < 2:
            continue
        if len(widths) != 1:
            issues.append(
                {
                    "delimiter": delimiter,
                    "widths": dict(widths),
                    "message": "Inconsistent column counts.",
                }
            )
            continue
        fields = []
        for i, values in enumerate(zip(*rows, strict=True)):
            types = Counter(_decoded(v, None).kind for v in values)
            fields.append(
                {
                    "position": i,
                    "types": dict(sorted(types.items())),
                    "empty": values.count(""),
                    "support": len(rows),
                }
            )
        candidates.append(
            dict(
                delimiter=delimiter,
                column_count=len(fields),
                fields=fields,
                support=len(rows),
                possible_headers=sum(valid_headers(row) for row in rows),
            )
        )
    if not candidates:
        status = "conflicting_layouts" if issues else "unsupported"
    elif len(candidates) > 1:
        status = "ambiguous_layout"
    elif candidates[0]["support"] < 2:
        status = "insufficient_evidence"
    else:
        status = "inferred"
    return {"status": status, "candidates": candidates, "issues": issues}


def positional_report(page: dict, schema: PositionSchema) -> dict:
    """Rebuild aligned evidence only after an operator has chosen a dialect."""
    if page["group"]["fingerprint_version"] != FINGERPRINT_VERSION or page[
        "total"
    ] != len(page["samples"]):
        raise ValueError("Unsupported or incomplete evidence.")
    records = [s["raw_record"] for s in page["samples"]]
    rows = _native_rows(records, schema.delimiter)
    count = len(rows)
    if count < 2 or len(rows[0]) < 2 or len({len(row) for row in rows}) != 1:
        raise ParseError(
            "Choose a consistent delimiter with at least two distinct records and two columns."
        )
    names = schema.labels(len(rows[0]))
    if names in rows or (
        schema.delimiter == "\t" and any(row[0].startswith("#") for row in rows)
    ):
        raise ParseError(
            "Select a data-only group. Supply headers and metadata separately."
        )
    conn = schema.connection_types(names)
    port_transport = conn and all(
        row[names.index("proto")] in ("tcp", "udp") for row in rows
    )
    fields = []
    for i, values in enumerate(zip(*rows, strict=True)):
        key = names[i] if names else None
        field = _column(i, tuple(_decoded(v, key) for v in values), True)
        if conn and key in ZEEK and (key.endswith("_h") or port_transport):
            field["zeek_endpoint"] = True
        if schema.zeek_time and key == "ts":
            _epoch_evidence(field, values, "unix_seconds")
        fields.append(field)
    return dict(
        group_id=page["group"]["group_id"],
        status="inferred",
        layout="positional",
        retained_samples=len(records),
        distinct_samples=count,
        duplicate_samples=len(records) - count,
        layout_support=count,
        delimiter=schema.delimiter,
        delimiter_support={schema.delimiter: count},
        evidence_version=EVIDENCE_VERSION,
        key_support=dict.fromkeys(names, count),
        fields=fields,
    )
