"""Pure parsing and exhaustive auto detector scaling, with no file I/O in timers."""

import json
from pathlib import Path

from logbridge.parsers import ParseError
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.registry import (
    UnrecognizedFormat,
    load_custom_definition,
    load_parser_registry,
    record_parser,
)

from .metrics import check, timer
from .records import BUILTINS, DEFINITION, FIREWALL, active, native, sample

KINDS = (
    *BUILTINS,
    "auto",
    "mixed",
    "v1",
    "csv",
    "tsv",
    "active",
    "unknown",
    "malformed",
)


def parsing(root: Path, kind: str, count: int, seed: int):
    if kind == "active":
        snapshot, digest = active(root / "registry.db")
        parse = record_parser("auto", snapshot.parsers)
    elif kind == "v1":
        parse = DeclarativeParser(load_custom_definition(DEFINITION)).parse
    elif kind in ("csv", "tsv"):
        parse = native(kind).parse
    else:
        parse = record_parser(kind if kind in BUILTINS else "auto")
    records = [sample("ufw" if kind == "auto" else kind, i, seed) for i in range(count)]

    def trial(warm: bool):
        rows = records[:200] if warm else records
        with timer(len(rows)) as metrics:
            for raw, expected in rows:
                try:
                    event = parse(raw)
                except UnrecognizedFormat:
                    check(expected == "unknown", "unexpected zero match")
                except ParseError:
                    check(expected == "malformed", "unexpected rejection")
                else:
                    check(
                        event.parser_id == expected and event.raw_log == raw,
                        "selection or body",
                    )
                    if kind == "active":
                        check(
                            event.definition_sha256 == digest
                            and event.registry_revision == snapshot.revision,
                            "revision",
                        )
        return metrics

    return trial


def registry(root: Path, kind: str, count: int, seed: int):
    """Time the production auto entry point. Keep the same hit and miss across sizes."""
    mode, size = kind.split("-")
    for i in range(int(size)):
        spec = json.loads(DEFINITION.read_text())
        spec.update(parser_id=f"bench-{i}", detect={"prefix": f"BENCH-{i}|"})
        (root / f"{i:02}.json").write_text(json.dumps(spec))
    parse = record_parser("auto", load_parser_registry(root))
    if mode == "custom":
        rows = [
            FIREWALL.replace("SYN-FW", f"BENCH-{int(size) - 1}") + f"-{seed}-{i}"
            for i in range(count)
        ]
        expected = f"bench-{int(size) - 1}"
    else:
        expected = "ufw" if mode == "hit" else "unknown"
        rows = [sample(expected, i, seed)[0] for i in range(count)]

    def trial(warm: bool):
        stream = rows[:200] if warm else rows
        with timer(len(stream)) as metrics:
            for raw in stream:
                try:
                    event = parse(raw)
                except UnrecognizedFormat:
                    check(mode == "miss", "missing match")
                else:
                    check(
                        event.parser_id == expected and event.raw_log == raw,
                        "selection or body",
                    )
        return metrics

    return trial
