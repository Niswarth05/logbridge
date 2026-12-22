"""Compare normalized events with independent labels, without inspecting mappings."""

from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from typing import NotRequired, TypedDict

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


class DirectionWarning(TypedDict):
    """A gap in paired labels without disclosing any sample values."""

    fields: list[str]
    message: str


class ValidationReport(TypedDict):
    """Counts are over requested sample-field pairs, including evidence gaps."""

    status: str
    total: int
    compared: int
    mismatches: int
    parse_errors: int
    samples: list[SampleResult]
    direction_warnings: NotRequired[list[DirectionWarning]]


def _direction_warnings(batches: Sequence[Expectations]) -> list[DirectionWarning]:
    """Check canonical labels within each record, across the entire cohort."""
    warnings: list[DirectionWarning] = []
    scope = batches[0].fields
    if any(batch.fields != scope for batch in batches):
        raise ValueError(
            "A cohort must use the same expectation fields in every batch."
        )
    for source, destination in (
        ("source_ip", "destination_ip"),
        ("source_port", "destination_port"),
    ):
        if source not in scope or destination not in scope:
            continue
        paired = seen = False
        observations = (
            sample.expected for batch in batches for sample in batch.samples
        )
        for labels in observations:
            if source in labels or destination in labels:
                seen = True
            if source not in labels or destination not in labels:
                continue
            paired = True
            # An explicit absence and a known value distinguish a swap.
            if labels[source] != labels[destination]:
                break
        else:
            if not seen:
                continue
            reason = (
                "always have equal labels" if paired else "are never labeled together"
            )
            warnings.append(
                {
                    "fields": [source, destination],
                    "message": (
                        f"{source} and {destination} {reason}. Direction is unverified. "
                        "Add a sample with different known values for both fields."
                    ),
                }
            )
    return warnings


def _status(failed: bool, compared: int, total: int, limited: bool = False) -> str:
    if failed:
        return "failed"
    if not compared:
        return "unassessed"
    return "passed" if compared == total and not limited else "partially_assessed"


def validate_samples(
    parse: Callable[[str], Event], labels: Expectations
) -> ValidationReport:
    """Assess one independent expectation file without consulting its candidate."""
    return next(validate_batches(parse, (labels,)))


def validate_batches(
    parse: Callable[[str], Event], batches: Sequence[Expectations]
) -> Iterator[ValidationReport]:
    """Stream reports for a single cohort without resetting direction at batch boundaries."""
    if not batches:
        return
    warnings = _direction_warnings(batches)
    for labels in batches:
        yield _compare(parse, labels, warnings)


def _compare(
    parse: Callable[[str], Event],
    labels: Expectations,
    warnings: list[DirectionWarning],
) -> ValidationReport:
    limited = {name for warning in warnings for name in warning["fields"]}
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
            status = "passed" if matches else "failed"
            if matches and field in limited:
                status = "partially_assessed"
            fields[field] = {
                "status": status,
                "expected": expected,
                "actual": value,
            }
        counts = Counter(item["status"] for item in fields.values())
        checked = len(fields) - counts["unassessed"]
        compared += checked
        mismatches += counts["failed"]
        samples.append(
            {
                "id": sample.sample_id,
                "status": _status(
                    rejected or counts["failed"] > 0,
                    checked,
                    len(fields),
                    counts["partially_assessed"] > 0,
                ),
                "parse_error": rejected,
                "fields": fields,
            }
        )
    total = len(labels.fields) * len(samples)
    report: ValidationReport = {
        "status": _status(errors + mismatches > 0, compared, total, bool(warnings)),
        "total": total,
        "compared": compared,
        "mismatches": mismatches,
        "parse_errors": errors,
        "samples": samples,
    }
    if warnings:
        report["direction_warnings"] = warnings
    return report
