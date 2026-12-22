"""Sequenced synthetic stimuli and genuine reviewed parser fixtures."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from benchmarks.real.workflow import activate
from logbridge.mapping_validation import Assignment
from logbridge.parser_generation import ParserSettings, generate_parser
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.definition import parse_definition
from logbridge.registration import RegistrationService, Review
from logbridge.registry_runtime import load_snapshot
from logbridge.storage import open_event_database
from logbridge.unknown_queries import retained_group, suggestions
from logbridge.unknown_storage import RetentionPolicy, UnknownStore

from .metrics import check

SAMPLES = Path(__file__).resolve().parents[2] / "datasets/samples"
UFW, _, SSH, HTTP, _ = (SAMPLES / "mixed.log").read_text().splitlines()
FIREWALL = (SAMPLES / "declarative/firewall.txt").read_text().strip()
DEFINITION = SAMPLES / "declarative/definitions/lab-firewall.json"
DISCOVERY = (SAMPLES / "advanced-discovery.txt").read_text().splitlines()
EPOCH = datetime(2000, 1, 1, tzinfo=UTC)
BUILTINS = ("ufw", "ssh", "nginx")


def sample(kind: str, i: int, seed: int) -> tuple[str, str]:
    """Return original text and expected selection. Every stream has unique bodies."""
    seq = f"{seed}-{i:07d}"
    if kind == "mixed":
        kind = BUILTINS[(i + seed) % 3]
    if kind == "ufw":
        return UFW + " SEQ=" + seq, kind
    if kind == "ssh":
        return SSH.replace("bob", "user" + seq), kind
    if kind == "nginx":
        return HTTP.replace("/login", "/" + seq), kind
    if kind == "unknown":
        return f"LAB device={i % 7} peer=192.0.2.{i % 240 + 1} seq={seq}", kind
    if kind == "malformed":
        return "[UFW BLOCK] broken-" + seq, kind
    if kind == "active":
        return DISCOVERY[i % 2].replace(
            "5123" + str(4 + i % 2), str(10000 + i % 50000)
        ) + " SEQ=" + seq, "bench-active"
    if kind in ("csv", "tsv"):
        sep = "," if kind == "csv" else "\t"
        return sep.join(
            ['"192.0.2.1"', "2001:db8::20", "443", "TCP", f'"edge{sep}{seq}"', ""]
        ), "bench-" + kind
    if kind == "v1":
        return FIREWALL + seq, "lab-firewall"
    raise ValueError(kind)


def native(kind: str) -> DeclarativeParser:
    """Use the production schema validator for both six-column dialects."""
    definition = json.loads(DEFINITION.read_text())
    definition.update(
        schema_version=2,
        parser_id="bench-" + kind,
        detect={"mode": "explicit"},
        extract=dict(
            kind="csv",
            delimiter="," if kind == "csv" else "\t",
            headers=[],
            fields=["client", "server", "port", "protocol", "note", "spare"],
        ),
        mappings=[
            dict(mapping, required=True) for mapping in definition["mappings"][2:]
        ],
    )
    return DeclarativeParser(parse_definition(json.dumps(definition).encode()))


def seed_groups(path: Path) -> str:
    with open_event_database(path) as db:
        store = UnknownStore(db, RetentionPolicy())
        for i, line in enumerate(DISCOVERY, 1):
            store.retain(
                line.encode(),
                received_at=EPOCH + timedelta(seconds=i),
                source_type="file",
                line_number=i,
            )
        return db.execute(
            "SELECT group_id FROM unknown_samples WHERE line_number=1"
        ).fetchone()[0]


def active(path: Path):
    """Exercise approval, activation and a pinned revision in a clean fixture."""
    gid = seed_groups(path)
    page = retained_group(path, gid)
    report = suggestions(page)
    assignments = tuple(
        Assignment(f["position"], f["key"], f["target"]) for f in report["suggested"]
    )
    detection = report["detection"]
    settings = ParserSettings(
        "bench-active",
        "Synthetic",
        "1.0.0",
        "network",
        "firewall",
        "lab",
        detection["prefix"],
        tuple(detection["contains"]),
        True,
        True,
    )
    args = (gid, page["revision"], assignments, settings)
    draft = generate_parser(page, *args)
    review = Review(*args, draft.digest)
    service = RegistrationService(path)
    result = service.test(review)
    check(result["passed"], "synthetic approval failed")
    service.register(
        review,
        review_token=result["review_token"],
        approved=True,
        acknowledge_warnings=True,
        acknowledge_semantic_risk=True,
    )
    activate(path, settings.parser_id, "activate", settings.version)
    return load_snapshot(path), draft.digest
