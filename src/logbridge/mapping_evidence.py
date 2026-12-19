"""Bounded, value-free validation counts for aligned Stage 3 columns."""

from collections import Counter
from collections.abc import Iterable
from datetime import datetime

from logbridge.normalization import (
    normalize_epoch,
    normalize_iso_timestamp,
    normalize_time_local,
    parse_http_status,
    parse_network_protocol,
    parse_port,
)

EVIDENCE_VERSION = 1
ACTION_VALUES = {
    "ALLOW": "allow",
    "ACCEPT": "allow",
    "PERMIT": "allow",
    "BLOCK": "block",
    "DENY": "block",
}
OUTCOME_VALUES = {
    "SUCCESS": "success",
    "ACCEPTED": "success",
    "FAILURE": "failure",
    "FAILED": "failure",
}
TIME_BUCKETS = (
    "explicit_utc",
    "explicit_offset",
    "unknown_local_offset",
    "without_timezone",
    "missing_year",
    "invalid_timestamp",
)


def _timestamp_bucket(value: str) -> str:
    """Classify a v1 timestamp token without inferring any missing component."""
    if value[0].isalpha():
        return "missing_year"
    if value.startswith("["):
        value = value[1:-1]
        normalized, _ = normalize_time_local(value)
    else:
        normalized, _ = normalize_iso_timestamp(value)
    if normalized is None:
        # A missing zone and a malformed date both have no normalized time.
        try:
            local = datetime.fromisoformat(value)
        except ValueError:
            return "invalid_timestamp"
        return "without_timezone" if local.tzinfo is None else "invalid_timestamp"
    if value.endswith("Z"):
        return "explicit_utc"
    if value.endswith(("-00:00", "-0000")):
        return "unknown_local_offset"
    return "explicit_offset"


def valid_epochs(values: Iterable[str], unit: str) -> int:
    """Count exact, representable values for a declared Unix unit."""
    count = 0
    for value in values:
        try:
            normalize_epoch(value, unit)
        except ValueError:
            continue
        count += 1
    return count


def validation_counts(tokens: Iterable[tuple[str, str]]) -> dict[str, int]:
    """Count compatible values independently of key names, once per distinct body."""
    counts: Counter[str] = Counter()
    for kind, value in tokens:
        if kind == "integer":
            for metric, convert in (
                ("valid_port", parse_port),
                ("valid_http_status", parse_http_status),
            ):
                try:
                    convert(value)
                except ValueError:
                    continue
                counts[metric] += 1
        elif kind == "text" and value.isascii():
            name = value.upper()
            counts["recognized_action"] += name in ACTION_VALUES
            counts["recognized_authentication"] += name in OUTCOME_VALUES
            try:
                parse_network_protocol(name)
            except ValueError:
                continue
            counts["recognized_protocol"] += 1
        elif kind == "timestamp":
            counts[_timestamp_bucket(value)] += 1
    return {
        name: counts[name]
        for name in (
            "valid_port",
            "valid_http_status",
            "recognized_action",
            "recognized_authentication",
            "recognized_protocol",
            *TIME_BUCKETS,
        )
    }
