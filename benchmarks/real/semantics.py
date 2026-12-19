"""Stage 7A.3 offline mapping comparison. Only aggregates leave the harness."""

import argparse
import json
from collections import Counter
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from logbridge.candidate_mapping import suggest_mappings
from logbridge.fingerprint import structural_fingerprint
from logbridge.mapping_validation import Assignment, validate_mappings
from logbridge.parser_generation import ParserSettings, generate_parser
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.structural_groups import summarize
from logbridge.unknown_analysis import analyze_samples
from logbridge.unknown_queries import suggestions

from .acquire import verify
from .corpus import FIREWALL, FLOW, Record, digest, load, split
from .metrics import decisions, mapping, ratio, scores
from .native import fresh_firewall, schemas
from .structural import unused
from .workflow import ROLES, ZEEK_ROLES, reference, score, train


def rates(counts):
    correct, wrong, missed = (counts[k] for k in ("correct", "wrong", "missed"))
    return {
        **scores(counts),
        "f1": ratio(2 * correct, 2 * correct + wrong + missed),
        "accuracy": ratio(correct + counts["abstained"], counts["positions"]),
    }


def enriched(report):
    return {
        k: rates(v) if k == "total" else {name: rates(item) for name, item in v.items()}
        for k, v in report.items()
    }


def annotated():
    """No imports from the implementation vocabulary for these frozen labels."""
    fixture = Path(__file__).parents[2] / "datasets/samples/semantic-mapping.json"
    labels = json.loads(fixture.read_text())
    result = {}
    for kind, items in (("aligned", labels["cases"]), ("optional", labels["optional"])):
        counts = Counter()
        for item in items:
            if kind == "optional":
                lines, key, expected = item
                pairs = [("v1-" + structural_fingerprint(r), r) for r in lines]
                (family,) = summarize(pairs, pairs[0][0])["families"]
                (entry,) = [e for e in family["optional_mappings"] if e["key"] == key]
                targets = [expected]
                actual = {0: entry["target"]} if "target" in entry else {}
            else:
                lines, targets = item
                report = suggest_mappings(analyze_samples(lines, mapping_evidence=True))
                actual = {s["position"]: s["target"] for s in report["suggested"]}
            counts.update(decisions(dict(enumerate(targets)), actual))
            counts["positions"] += len(targets)
        result[kind] = rates(counts)
    return result


def page(rows):
    return dict(
        group=dict(fingerprint_version=1, group_id="probe", occurrences=len(rows)),
        revision="probe",
        total=len(rows),
        samples=[dict(raw_record=r) for r in rows],
    )


def cohort_scores(cohort, confirmed):
    def review(name, rows):
        return suggestions(page(rows), confirmed[name])

    def manual(name, rows):
        # Apply the pre-existing source roles and the same action eligibility
        # criteria as the labeled probes, then validate every decision.
        roles = dict(ROLES if name == FIREWALL else ZEEK_ROLES)
        if name == FIREWALL and all(r.split(",")[4] in ("allow", "deny") for r in rows):
            roles[4] = "action"
        schema = confirmed[name]
        names = schema.labels(len(rows[0].split(schema.delimiter)))
        assignments = [Assignment(i, k, roles.get(i)) for i, k in enumerate(names)]
        checked = validate_mappings(page(rows), assignments, schema)
        if not checked["valid"]:
            raise ValueError("Reviewer assignment failed.")
        return dict(
            analysis_status="reviewed",
            suggested=[f for f in checked["fields"] if f["target"]],
        )

    return {
        name: enriched(mapping(cohort, review=fn))
        for name, fn in (("automatic", None), ("header", review), ("manual", manual))
    }


def fresh_rows(root, previous):
    """Exclude original and both supplemental UCI cohorts, including near copies."""

    def key(line):
        fields = line.split(",")
        return (fields[0], fields[2], *fields[4:])

    old = previous + fresh_firewall(root, previous) + unused(root, previous)
    seen = {key(r.raw) for r in old}
    with ZipFile(root / "firewall.zip") as archive:
        lines = archive.read("log2.csv").decode("ascii").splitlines(keepends=True)[1:]
    return [
        Record(r, "ports", r.split(",")[1])
        for r in sorted(set(lines), key=digest)
        if key(r) not in seen
    ][:4096]


def check_time(schema, examples, controls):
    schema = replace(schema, zeek_time=True)
    data = page([r.raw for r in examples[:16]])
    review = suggestions(data, schema)
    assignments = [
        Assignment(f["position"], f["key"], f.get("target"))
        for f in review["suggested"] + review["unresolved"]
    ]
    settings = ParserSettings(
        "time-probe",
        "Epoch review",
        "1.0.0",
        "network",
        "connection",
        "zeek",
        "",
        (),
        True,
        True,
        schema,
    )
    draft = generate_parser(data, "probe", "probe", assignments, settings)
    parser = DeclarativeParser(draft.definition)
    exact = 0
    for r in controls:
        ts = r.raw.split("\t")[0]
        expected = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(
            microseconds=int(Decimal(ts) * 1_000_000)
        )
        event = parser.parse(r.raw)
        exact += (
            event.raw_log == r.raw
            and event.original_timestamp == ts
            and event.normalized_timestamp == expected
        )
    return dict(records=len(controls), exact=exact, definition_sha256=draft.digest)


def aws_example(path):
    if (
        sha256(path.read_bytes()).hexdigest()
        != "27a81e72647b4ec123630171450ebe40bb1991c0a1d7b74961affb8cd83852f4"
    ):
        raise ValueError("Unexpected AWS documentation example.")
    rows = path.read_text().splitlines()
    data = page(rows)
    truth = {
        i: {
            3: "source_ip",
            4: "destination_ip",
            5: "source_port",
            6: "destination_port",
        }.get(i)
        for i in range(14)
    }
    manual = validate_mappings(data, [Assignment(i, None, t) for i, t in truth.items()])
    if not manual["valid"]:
        raise ValueError("AWS manual validation failed.")
    result = {}
    for mode, fields in (
        ("automatic", suggestions(data)["suggested"]),
        ("manual", manual["fields"]),
    ):
        counts = decisions(
            truth, {f["position"]: f["target"] for f in fields if f["target"]}
        )
        counts["positions"] = 14
        result[mode] = rates(counts)
    return result


def run(root, aws=None):
    verify(root)
    sources = load(root)
    confirmed = schemas(root)
    discovery = {k: split(k, sources[k])[0] for k in confirmed}
    # Freeze the same reviewed two-port definition using only discovery data.
    with TemporaryDirectory(prefix="logbridge-semantic-") as directory:
        training = [
            replace(r, fields=reference(FIREWALL, r)) for r in discovery[FIREWALL]
        ]
        _, registry = train(
            Path(directory) / "review.db",
            FIREWALL,
            training,
            adapted=False,
            schema=confirmed[FIREWALL],
        )
        if registry is None:
            raise ValueError("Failed to freeze the reviewed UCI parser.")
        fresh = fresh_rows(root, sources[FIREWALL])
        execution = score(FIREWALL, {FIREWALL: fresh}, registry, False)
    return dict(
        synthetic=annotated(),
        original=cohort_scores(discovery, confirmed),
        timestamp=check_time(
            confirmed[FLOW], discovery[FLOW], split(FLOW, sources[FLOW])[1]
        ),
        fresh=dict(
            records=len(fresh),
            execution=execution,
            sha256=digest("".join(digest(r.raw) for r in fresh)),
            services=len({r.cluster for r in fresh}),
            scores=cohort_scores({FIREWALL: fresh}, confirmed),
        ),
        aws=aws_example(aws) if aws else None,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--aws", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.data, args.aws), sort_keys=True, indent=2))
