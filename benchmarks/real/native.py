"""Stage 7A.1 supplement. Freeze native definitions before scoring original rows."""

import argparse
import json
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from logbridge.parsers import ParseError
from logbridge.tabular import PositionSchema, columns
from logbridge.unknown_queries import suggestions

from .__main__ import engine_digest
from .acquire import verify
from .corpus import FIREWALL, FLOW, Record, digest, load, split
from .metrics import mapping
from .workflow import reference, score, train


def schemas(root: Path) -> dict[str, PositionSchema]:
    """Script operator confirmation of the source's actual names and delimiter."""
    with ZipFile(root / "firewall.zip") as archive, archive.open("log2.csv") as stream:
        header = stream.readline(8192).decode("ascii")
    with (root / "zeek.tsv").open(newline="") as stream:
        metadata = "".join(stream.readline(1024) for _ in range(8))
    return {FIREWALL: PositionSchema(",", header), FLOW: PositionSchema("\t", metadata)}


def fresh_firewall(root: Path, previous: list[Record]) -> list[Record]:
    """Exclude every Stage 7A destination service and all near copies of that cohort."""

    def related(line):
        cols = line.split(",")
        return tuple([cols[0], cols[2], *cols[4:]])

    seen = {related(row.raw) for row in previous}
    services = {row.cluster for row in previous}
    with ZipFile(root / "firewall.zip") as archive:
        lines = archive.read("log2.csv").decode("ascii").splitlines(keepends=True)[1:]
    return [
        Record(line, "ports", port)
        for line in sorted(set(lines), key=digest)
        if (port := line.split(",")[1]) not in services and related(line) not in seen
    ]


def run(root: Path) -> dict:
    verify(root)
    data = load(root)
    confirmed = schemas(root)
    parts = {name: split(name, rows) for name, rows in data.items()}
    discovery = {name: parts[name][0] for name in confirmed}
    held = {name: p[1] for name, p in parts.items()}
    results = {}
    frozen = {}

    def review(name, examples):
        page = {
            "group": {"fingerprint_version": 1, "group_id": "probe"},
            "revision": "probe",
            "total": len(examples),
            "samples": [{"raw_record": raw} for raw in examples],
        }
        return suggestions(page, confirmed[name])

    with TemporaryDirectory(prefix="native-evaluation-") as directory:
        for name, schema in confirmed.items():
            rows = [replace(r, fields=reference(name, r)) for r in discovery[name]]
            path = Path(directory) / (name + ".db")
            probe = None
            if name == FLOW:
                probe, registry = train(
                    path.with_suffix(".flow"),
                    name,
                    rows,
                    adapted=False,
                    schema=replace(schema, automatic=True),
                )
                if registry:
                    frozen[name] = registry
                    results[name] = probe
                    continue
            results[name], frozen[name] = train(
                path, name, rows, adapted=False, schema=schema
            )
            if probe:
                results[name]["automatic_probe"] = probe
    for name, registry in frozen.items():
        if registry is None:
            raise AssertionError("Native approval failed")
        results[name]["regression"] = score(name, held, registry, False)
        detector = registry["study-" + name.lower()]()
        # Unlike a disabled automatic detector, forced selection can accept lookalikes.
        forced = 0
        for family, rows in held.items():
            if family == name:
                continue
            for control in rows:
                try:
                    detector.parse(control.raw)
                except ParseError:
                    continue
                forced += 1
        results[name]["forced_control_events"] = forced
        width = len(detector.definition.extraction.fields)
        schema = confirmed[name]
        count = 0
        for row in data[name]:
            try:
                count += len(columns(row.raw, schema.delimiter)) == width
            except ParseError:
                pass
        results[name]["correct_width"] = [count, len(data[name])]
        if name == FIREWALL:
            fresh = fresh_firewall(root, data[name])
            results[name]["fresh_sha256"] = digest(
                "".join(digest(r.raw) for r in fresh)
            )
            results[name]["fresh"] = score(name, {name: fresh}, registry, False)
    return dict(
        protocol="stage7a1",
        engine_sha256=engine_digest(),
        native=results,
        unlabeled=mapping(discovery),
        confirmed_headers=mapping(discovery, review=review),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(args.data.resolve()):
        parser.error("Use an output path outside the dataset directory.")
    args.output.parent.mkdir(exist_ok=True, parents=True)
    args.output.write_text(json.dumps(run(args.data), indent=2, sort_keys=True) + "\n")
    print("Aggregate native report written to", args.output)
