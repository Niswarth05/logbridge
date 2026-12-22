"""Offline Stage 8C. Freeze reference values before constructing any candidates."""

import argparse
import csv
import json
from collections import Counter
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

from logbridge.expectations import Expectations, parse_expectations
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.definition import parse_definition
from logbridge.parsers.nginx import NginxParser
from logbridge.parsers.ssh import SshParser
from logbridge.semantic_validation import validate_batches

from .acquire import verify
from .corpus import FIREWALL, FLOW, SHOP, WEB, load, split

# Hypotheses set before scoring. Each row is one candidate / cohort decision.
TRIALS = (
    ("OpenSSH", "control"),
    (WEB, "control"),
    (SHOP, "control"),
    (FIREWALL, "control"),
    (FLOW, "control"),
    (FIREWALL, "swap_ports"),
    (FIREWALL, "missing_destination"),
    (FIREWALL, "nat_ports"),
    (FLOW, "swap_ips"),
    (FLOW, "swap_ports"),
    (FLOW, "wrong_protocol"),
    ("equal_ports", "control"),
    ("equal_ports", "swap_ports"),
    ("protocol_only", "control"),
    ("protocol_only", "swap_ips"),
    ("no_labels", "control"),
    ("no_labels", "swap_ips"),
)


def _freeze(fields, entries):
    """Deduplicate bodies before batching. Return immutable labels and a cohort digest."""
    seen = set()
    samples = []
    for raw, expected in entries:
        body = raw.rstrip("\r\n")
        if body not in seen:
            seen.add(body)
            samples.append(dict(id=f"r{len(samples)}", record=raw, expected=expected))
    if not samples:
        raise ValueError("Empty reference cohort")
    digest = sha256()
    batches = []
    for start in range(0, len(samples), 32):
        doc = dict(schema_version=1, fields=fields, samples=samples[start : start + 32])
        payload = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
        batches.append(parse_expectations(payload))
        digest.update(payload)
    return tuple(batches), dict(records=len(samples), sha256=digest.hexdigest())


def freeze(root: Path) -> tuple[dict[str, tuple[Expectations, ...]], dict]:
    """Read only publisher annotations, producer headers and the existing CLF reader."""
    verify(root)
    data = load(root)
    groups = {}
    manifest = {}

    def add(name, fields, examples):
        groups[name], manifest[name] = _freeze(fields, examples)

    for name, fields in (
        (
            "OpenSSH",
            [
                "source_ip",
                "source_port",
                "username",
                "auth_method",
                "outcome",
                "invalid_user",
                "destination_port",
                "normalized_timestamp",
            ],
        ),
        (WEB, ["http_status", "response_body_bytes", "normalized_timestamp"]),
        (SHOP, ["http_status", "response_body_bytes", "normalized_timestamp"]),
    ):
        add(
            name,
            fields,
            (
                (row.raw, {key: row.fields[key] for key in fields})
                for row in data[name]
                if row.expected
            ),
        )
    with ZipFile(root / "firewall.zip") as archive:
        with archive.open("log2.csv") as stream:
            header = next(csv.reader([stream.readline().decode("ascii")]))
    firewall = []
    for row in split(FIREWALL, data[FIREWALL])[1]:
        source = dict(zip(header, next(csv.reader([row.raw])), strict=True))
        firewall.append(
            (
                row.raw,
                dict(
                    source_port=int(source["Source Port"]),
                    destination_port=int(source["Destination Port"]),
                ),
            )
        )
    ports = ["source_port", "destination_port"]
    add(FIREWALL, ports, firewall)
    add(
        "equal_ports",
        ports,
        [(r, e) for r, e in firewall if e["source_port"] == e["destination_port"]],
    )
    with (root / "zeek.tsv").open() as stream:
        names = (
            next(line for line in stream if line.startswith("#fields\t"))
            .strip()
            .split("\t")[1:]
        )
    flows = []
    for row in split(FLOW, data[FLOW])[1]:
        source = dict(zip(names, row.raw.rstrip("\r\n").split("\t"), strict=True))
        flows.append(
            (
                row.raw,
                dict(
                    source_ip=source["id.orig_h"],
                    destination_ip=source["id.resp_h"],
                    source_port=int(source["id.orig_p"]),
                    destination_port=int(source["id.resp_p"]),
                    network_protocol=source["proto"].upper(),
                ),
            )
        )
    fields = ports + ["source_ip", "destination_ip", "network_protocol"]
    add(FLOW, fields, flows)
    add(
        "protocol_only",
        fields,
        [(r, {"network_protocol": e["network_protocol"]}) for r, e in flows],
    )
    add("no_labels", fields, [(r, {}) for r, _ in flows])
    return groups, manifest


def candidate(group: str, variant: str):
    """Use fixed positions independent of the reference reader and its headers."""
    if group == "OpenSSH":
        return SshParser().parse
    if group in (WEB, SHOP):
        return NginxParser().parse
    firewall = group in (FIREWALL, "equal_ports")
    mappings = []

    def assign(target, index, kind, **options):
        mappings.append(
            dict(source=f"f{index}", target=target, type=kind, required=True, **options)
        )

    ports = (0, 1) if firewall else (3, 5)
    if variant == "nat_ports":
        ports = (2, 3)
    if variant == "swap_ports":
        ports = ports[::-1]
    assign("source_port", ports[0], "port")
    if variant != "missing_destination":
        assign("destination_port", ports[1], "port")
    if not firewall:
        src, dst = (4, 2) if variant == "swap_ips" else (2, 4)
        assign("source_ip", src, "ip")
        assign("destination_ip", dst, "ip")
        protocols = {"tcp": "TCP", "udp": "UDP"}
        if variant == "wrong_protocol":
            protocols = {"tcp": "UDP", "udp": "TCP"}
        assign("network_protocol", 6, "string", values=protocols)
    definition = dict(
        schema_version=2,
        parser_id="eval-native",
        version="1.0.0",
        name="Evaluation",
        description="Offline position probe.",
        detect={"mode": "explicit"},
        extract=dict(
            kind="csv",
            fields=[f"f{i}" for i in range(12 if firewall else 21)],
            headers=[],
            delimiter="," if firewall else "\t",
        ),
        event=dict(category="network", event_type="flow", source_type="lab"),
        mappings=mappings,
    )
    return DeclarativeParser(parse_definition(json.dumps(definition).encode())).parse


def score(group: str, variant: str, batches: tuple[Expectations, ...]) -> dict:
    """Fold batches without letting abstentions mask a single failed comparison."""
    parse = candidate(group, variant)
    counts = Counter()
    records = Counter()
    for result in validate_batches(parse, batches):
        records.update(sample["status"] for sample in result["samples"])
        for key in ("total", "compared", "mismatches", "parse_errors"):
            counts[key] += result[key]
    status = "unassessed"
    if records["failed"]:
        status = "failed"
    elif counts["compared"]:
        status = (
            "passed"
            if counts["compared"] == counts["total"]
            and not records["partially_assessed"]
            else "partially_assessed"
        )
    return dict(
        group=group, variant=variant, status=status, records=dict(records), **counts
    )


def evaluate(groups: dict[str, tuple[Expectations, ...]]) -> dict:
    """Separate false passes from faulty candidates with insufficient evidence."""
    trials = [score(group, variant, groups[group]) for group, variant in TRIALS]
    metrics = Counter()
    for trial in trials:
        bad = trial["variant"] != "control"
        failed = trial["status"] == "failed"
        passed = trial["status"] == "passed"
        metrics["faults"] += bad
        metrics["detected"] += bad and failed
        metrics["false_passes"] += bad and passed
        metrics["false_positives"] += not bad and failed
        metrics["missed_including_abstentions"] += bad and not failed
        metrics["decisive"] += passed or failed
        for key in ("total", "compared", "parse_errors"):
            metrics[key] += trial[key]
    return dict(trials=trials, metrics=dict(metrics))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--labels-only", action="store_true")
    args = parser.parse_args()
    groups, manifest = freeze(args.data)
    report = {"cohorts": manifest}
    if not args.labels_only:
        report.update(evaluate(groups))
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
