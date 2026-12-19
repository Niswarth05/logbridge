"""Offline Stage 7A evaluation. Emit aggregates only, with no parser or raw log exports."""

import argparse
import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from .acquire import MANIFEST, verify
from .corpus import FIREWALL, FLOW, SHOP, WEB, digest, load, split
from .discovery import retain
from .metrics import evaluate, mapping
from .workflow import reference, score, train


def engine_digest() -> str:
    """Fingerprint the actual imported Python engine separately from the study reference."""
    import logbridge

    root = Path(logbridge.__file__).parent
    content = sha256()
    for module in sorted(root.rglob("*.py")):
        content.update(module.relative_to(root).as_posix().encode())
        content.update(sha256(module.read_bytes()).digest())
    return content.hexdigest()


def run(root: Path) -> dict:
    verify(root)
    sources = load(root)
    discovery, held, partitions = {}, {}, {}
    for name, rows in sources.items():
        train_rows, controls, excluded = split(name, rows)
        discovery[name] = train_rows
        held[name] = controls
        partitions[name] = dict(
            total=len(rows),
            discovery=len(train_rows),
            held=len(controls),
            quarantined=excluded,
            discovery_sha256=digest("".join(digest(r.raw) for r in train_rows)),
            held_sha256=digest("".join(digest(r.raw) for r in controls)),
        )
    seen = {r.raw.strip() for rows in discovery.values() for r in rows}
    if any(r.raw.strip() in seen for rows in held.values() for r in rows):
        raise ValueError("Overlapping discovery and test records")
    groups, experiments, frozen = {}, {}, {}
    with TemporaryDirectory(prefix="logbridge-evaluation-") as temp:
        for name, rows in discovery.items():
            if not rows:
                continue
            if name not in (FIREWALL, FLOW):
                with closing(sqlite3.connect(":memory:")) as db:
                    groups[name] = retain(db, name, rows)
                continue
            annotated = [replace(row, fields=reference(name, row)) for row in rows]
            for adapted in (False, True):
                key = name + ("_named" if adapted else "_native")
                result, registry = train(
                    Path(temp) / (key + ".db"), name, annotated, adapted=adapted
                )
                experiments[key] = result
                if not adapted:
                    groups[name] = result["structure"]
                if registry:
                    frozen[key] = (name, registry, adapted)
    # No held-out record is passed to discovery, generation, review or activation.
    for key, (name, registry, adapted) in frozen.items():
        experiments[key]["test"] = score(name, held, registry, adapted)
    labelled = {name: discovery[name] for name in (FIREWALL, FLOW)}
    labelled["OpenSSH"] = sources["OpenSSH"]
    labelled[SHOP] = sources[SHOP]
    return {
        "protocol": "stage7a-v1",
        "engine_sha256": engine_digest(),
        "reference_commit": "f1da1a47ee297641f08ad67308303464b4c19628",
        "checksums": {name: item["sha256"] for name, item in MANIFEST.items()},
        "partitions": partitions,
        "builtins": {name: evaluate(rows) for name, rows in sources.items()},
        "discovery": groups,
        "generation": experiments,
        "mapping": {
            "native": mapping(labelled),
            "example": mapping({WEB: sources[WEB]}),
            "named": mapping(labelled, adapted=True),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(args.data.resolve()):
        parser.error("Keep the report outside the source directory.")
    try:
        report = run(args.data)
    except ValueError as exc:
        parser.error(str(exc))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("Aggregate evaluation report written to", args.output)


if __name__ == "__main__":
    main()
