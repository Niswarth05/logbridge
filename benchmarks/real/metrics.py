"""Record, template-pair and field-level metrics with explicit denominators."""

from collections import Counter, defaultdict
from collections.abc import Iterable
from math import comb

from logbridge.candidate_mapping import suggest_mappings
from logbridge.parsers import ParseError
from logbridge.parsers.registry import PARSERS, UnrecognizedFormat, record_parser
from logbridge.unknown_analysis import analyze_samples

from .corpus import FIREWALL, FLOW, SHOP, WEB, Record, named


def ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


OPTIONAL = {"username", "invalid_user", "referer", "user_agent", "response_body_bytes"}


def matches_field(actual: dict, name: str, expected: object) -> bool:
    """Respect omitted optional keys while checking value types and required nulls."""
    if name not in actual:
        return expected is None and name in OPTIONAL
    return actual[name] == expected and type(actual[name]) is type(expected)


def evaluate(rows: list[Record], registry=PARSERS, *, selection: str = "auto") -> dict:
    """Score detector choice separately from event production and exact values."""
    parse = record_parser(selection, registry)
    detectors = [factory() for factory in registry.values()]
    counts = Counter(
        total=len(rows),
        recognized=0,
        normalized=0,
        correctly_selected_events=0,
        wrong_selection=0,
        unknown=0,
        rejected=0,
        warnings=0,
        warning_records=0,
        expected=0,
        exact=0,
        strict_key_exact=0,
        malformed=0,
    )
    strict_correct = Counter()
    correct = Counter()
    checks = Counter()
    observed = observed_correct = 0
    for row in rows:
        counts["malformed"] += int(row.incomplete)
        counts["expected"] += int(row.expected is not None)
        matches = [p.parser_id for p in detectors if p.detect(row.raw)]
        if len(matches) == 1:
            counts[
                "recognized" if matches[0] == row.expected else "wrong_selection"
            ] += 1
        elif matches:
            counts["ambiguous"] += 1
        try:
            event = parse(row.raw)
        except UnrecognizedFormat:
            counts["unknown"] += 1
            counts["rejected"] += 1
            continue
        except ParseError:
            counts["rejected"] += 1
            continue
        counts["normalized"] += 1
        counts["warnings"] += len(event.validation_warnings)
        counts["warning_records"] += bool(event.validation_warnings)
        if event.parser_id != row.expected:
            continue
        counts["correctly_selected_events"] += 1
        actual = event.to_dict()
        exact = strict = True
        for key, value in {**row.fields, "raw_log": row.raw}.items():
            checks[key] += 1
            ok = matches_field(actual, key, value)
            strict_correct[key] += ok and key in actual
            strict &= ok and key in actual
            correct[key] += ok
            if key != "raw_log" and value is not None:
                observed += 1
                observed_correct += ok
            exact &= ok
        counts["exact"] += exact
        counts["strict_key_exact"] += strict
    fields = {key: [correct[key], total] for key, total in checks.items()}
    return {
        **counts,
        "fields": fields,
        "strict_key_accuracy": ratio(
            sum(strict_correct.values()), sum(checks.values())
        ),
        "observed_value_accuracy": ratio(observed_correct, observed),
        "observed_value_checks": observed,
        "normalization_rate": ratio(
            counts["correctly_selected_events"], counts["expected"]
        ),
        "field_accuracy": ratio(sum(correct.values()), sum(checks.values())),
        "detection_rate": ratio(counts["recognized"], counts["expected"]),
        "exact_recall": ratio(counts["exact"], counts["expected"]),
    }


def grouping(pairs: Iterable[tuple[str, str]]) -> dict:
    """Compare pairs via contingency counts, without enumerating quadratic record pairs."""
    cells = Counter(pairs)
    groups = Counter()
    labels = Counter()
    merges = Counter()
    fragments = Counter()
    for (group, label), n in cells.items():
        groups[group] += n
        labels[label] += n
        merges[group] += 1
        fragments[label] += 1

    def links(counts: Counter) -> int:
        return sum(comb(n, 2) for n in counts.values())

    tp = links(cells)
    return dict(
        records=sum(cells.values()),
        groups=len(groups),
        labels=len(labels),
        fragmented=sum(n > 1 for n in fragments.values()),
        merged=sum(n > 1 for n in merges.values()),
        mixed_records=sum(groups[g] for g, n in merges.items() if n > 1),
        true_pairs=tp,
        predicted_pairs=links(groups),
        reference_pairs=links(labels),
        precision=ratio(tp, links(groups)),
        recall=ratio(tp, links(labels)),
    )


def decisions(truth: dict[int, str | None], predictions: dict[int, str]) -> Counter:
    """A wrong role is a false positive and also misses the correct target."""
    if predictions.keys() - truth.keys():
        raise ValueError("Unannotated position in the mapping output")
    result = Counter(correct=0, wrong=0, abstained=0, missed=0)
    for pos, target in truth.items():
        proposal = predictions.get(pos)
        if proposal is None and target is None:
            result["abstained"] += 1
        if proposal is not None:
            result["correct" if proposal == target else "wrong"] += 1
        if target and proposal != target:
            result["missed"] += 1
    return result


def scores(counts: Counter) -> dict:
    good, bad, missing = (counts[k] for k in ("correct", "wrong", "missed"))
    return {
        **counts,
        "precision": ratio(good, good + bad),
        "recall": ratio(good, good + missing),
        "coverage": ratio(good + bad, counts["positions"]),
    }


def mapping(
    cohorts: dict[str, list[Record]], adapted: bool = False, *, review=None
) -> dict:
    """Preassigned source-schema roles. Score once per position, never once per copy."""
    cases = []
    for name, rows in cohorts.items():
        if name not in (FIREWALL, FLOW, "OpenSSH", WEB, SHOP) or (
            adapted and name not in (FIREWALL, FLOW)
        ):
            continue
        if name == FIREWALL:
            # Two verdict strata, preserving unsupported source actions as abstentions.
            for eligible in (True, False):
                values = [
                    r
                    for r in rows
                    if (r.raw.split(",")[4] in {"allow", "deny"}) == eligible
                ]
                if not eligible:
                    values.extend(
                        r for r in rows if r.raw.split(",")[4] in {"allow", "deny"}
                    )
                cases.append(
                    (
                        name,
                        "binary" if eligible else "mixed",
                        values,
                        12,
                        {
                            0: "source_port",
                            1: "destination_port",
                            4: "action" if eligible else None,
                        },
                    )
                )
        elif name == FLOW:
            cases.append(
                (
                    name,
                    "conn",
                    rows,
                    7,
                    {
                        2: "source_ip",
                        3: "source_port",
                        4: "destination_ip",
                        5: "destination_port",
                        6: "network_protocol",
                    },
                )
            )
        elif name in (WEB, SHOP):
            cases.append(
                (
                    name,
                    "combined",
                    [r for r in rows if not r.incomplete],
                    9,
                    {
                        0: "source_ip" if name == WEB else None,
                        3: "original_timestamp",
                        5: "http_status",
                    },
                )
            )
        else:
            for label, shift in (("E9", 0), ("E10", 2)):
                cases.append(
                    (
                        name,
                        label,
                        [r for r in rows if r.label == label],
                        12 + shift,
                        {
                            3: "outcome",
                            8 + shift: "source_ip",
                            10 + shift: "source_port",
                        },
                    )
                )
    total = Counter()
    targets = defaultdict(Counter)
    results = {}
    for name, label, rows, width, roles in cases:
        examples = list(
            dict.fromkeys(named(name, r) if adapted else r.raw for r in rows)
        )[:16]
        if len(examples) < 2:
            raise ValueError(f"Missing mapping evidence for {name} {label}")
        report = (
            review(name, examples)
            if review
            else suggest_mappings(analyze_samples(examples, mapping_evidence=True))
        )
        predicted = {
            field["position"]: field["target"] for field in report["suggested"]
        }
        truth = {pos: roles.get(pos) for pos in range(width)}
        # Yearless syslog time and numeric Zeek epochs lack an eligible full timestamp.
        counts = decisions(truth, predicted)
        counts["positions"] = width
        total.update(counts)
        for target in (set(truth.values()) | set(predicted.values())) - {None}:
            assigned = {p: t for p, t in predicted.items() if t == target}
            expected = {p: t if t == target else None for p, t in truth.items()}
            targets[target].update(decisions(expected, assigned))
            targets[target]["positions"] += width
        results[name + "_" + label] = {
            "records": len(examples),
            "status": report["analysis_status"],
            **scores(counts),
        }
    return {
        "total": scores(total),
        "by_target": {k: scores(v) for k, v in targets.items()},
        "cases": results,
    }
