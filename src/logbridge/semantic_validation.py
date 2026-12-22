"""Compare normalized events with independent labels, without inspecting mappings."""

from collections import Counter
from collections.abc import Callable
from typing import TypedDict

from logbridge.event import Event
from logbridge.expectations import Expectations, Value
from logbridge.parsers import ParseError


class FieldResult(TypedDict, total=False):
    """Only labeled fields carry expected values. Only comparisons carry actuals."""

    status: str
    expected: Value
    actual: object


class SampleResult(TypedDict):
    """A record-level decision without raw text or generated metadata."""

    id: str
    status: str
    parse_error: bool
    fields: dict[str, FieldResult]


class ValidationReport(TypedDict):
    """Counts are over requested sample-field pairs, including evidence gaps."""

    status: str
    total: int
    compared: int
    mismatches: int
    parse_errors: int
    samples: list[SampleResult]


def _status(failed: bool, compared: int, total: int) -> str:
    if failed:
        return "failed"
    if not compared:
        return "unassessed"
    return "passed" if compared == total else "partially_assessed"


def validate_samples(
    parse: Callable[[str], Event], labels: Expectations
) -> ValidationReport:
    """Assess labeled fields only. A rejected labeled record cannot satisfy even a null label."""
    samples: list[SampleResult] = []
    errors = compared = mismatches = 0
    for sample in labels.samples:
        fields: dict[str, FieldResult] = {}
        actual = None
        rejected = False
        if sample.expected:
            try:
                actual = parse(sample.record).to_dict()
            except ParseError:
                rejected = True
                errors += 1
        for field in labels.fields:
            if field not in sample.expected:
                fields[field] = {"status": "unassessed"}
                continue
            expected = sample.expected[field]
            if actual is None:
                fields[field] = {"status": "unassessed", "expected": expected}
                continue
            # Event omits some optional keys when their value is None.
            value = actual.get(field)
            matches = type(value) is type(expected) and value == expected
            fields[field] = {
                "status": "passed" if matches else "failed",
                "expected": expected,
                "actual": value,
            }
        counts = Counter(item["status"] for item in fields.values())
        checked = counts["passed"] + counts["failed"]
        compared += checked
        mismatches += counts["failed"]
        samples.append(
            {
                "id": sample.sample_id,
                "status": _status(
                    rejected or counts["failed"] > 0, checked, len(fields)
                ),
                "parse_error": rejected,
                "fields": fields,
            }
        )
    total = len(labels.fields) * len(samples)
    return {
        "status": _status(errors + mismatches > 0, compared, total),
        "total": total,
        "compared": compared,
        "mismatches": mismatches,
        "parse_errors": errors,
        "samples": samples,
    }
