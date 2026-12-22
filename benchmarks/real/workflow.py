"""Discovery-only review policy, registration and isolated historical checks."""

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

from logbridge.activation import prepare_change, transition
from logbridge.mapping_validation import Assignment
from logbridge.parser_generation import GenerationError, ParserSettings, generate_parser
from logbridge.parsers.registry import ParserRegistry
from logbridge.registration import RegistrationService, Review
from logbridge.registry_runtime import load_snapshot
from logbridge.reprocessing import ReprocessingService
from logbridge.reprocessing_storage import provenance
from logbridge.storage import load_event, verify_event
from logbridge.tabular import PositionSchema
from logbridge.unknown_analysis import native_layouts
from logbridge.unknown_queries import retained_group, suggestions

from .corpus import FIREWALL, Record, digest, named
from .discovery import retain
from .metrics import evaluate

ROLES = {0: "source_port", 1: "destination_port"}
ZEEK_ROLES = {
    2: "source_ip",
    3: "source_port",
    4: "destination_ip",
    5: "destination_port",
    6: "network_protocol",
}


def reference(name: str, row: Record) -> dict:
    """Use only source columns with documented roles. Preserve original action separately."""
    if name == FIREWALL:
        cols = row.raw.split(",")
        return dict(source_port=int(cols[0]), destination_port=int(cols[1]))
    cols = row.raw.split("\t")
    return dict(
        source_ip=cols[2],
        source_port=int(cols[3]),
        destination_ip=cols[4],
        destination_port=int(cols[5]),
        network_protocol=cols[6].upper(),
    )


def train(
    path: Path,
    name: str,
    rows: list[Record],
    *,
    adapted: bool,
    schema: PositionSchema | None = None,
) -> tuple[dict, ParserRegistry | None]:
    """Freeze reviewed detection literals and assignments before scoring any test data."""
    if schema and adapted:
        raise ValueError("Native trials must preserve the original bytes.")
    observations = (
        [replace(row, raw=named(name, row)) for row in rows] if adapted else rows
    )
    with closing(sqlite3.connect(path)) as db:
        retained = retain(db, name, observations)
        group_id = db.execute(
            "SELECT group_id FROM unknown_groups ORDER BY occurrences DESC,group_id LIMIT 1"
        ).fetchone()[0]
    page = retained_group(path, group_id)
    report = suggestions(page, schema)
    detector = report["detection"]
    parser_id = "study-" + name.lower()
    proposals = {m["position"]: m["target"] for m in report["suggested"]}
    roles = ROLES if name == FIREWALL else ZEEK_ROLES
    choices = tuple(
        Assignment(f["position"], f.get("key"), roles.get(f["position"]))
        for f in sorted(
            report["suggested"] + report["unresolved"], key=lambda f: f["position"]
        )
    )
    result = {
        "structure": retained,
        "suggestions": len(proposals),
        "manual_assignments": sum(
            proposals.get(i) != target for i, target in roles.items()
        )
        if choices
        else 0,
        "withheld": len(proposals.keys() - roles.keys()),
        "status": report["analysis_status"],
    }
    if schema:
        layout = native_layouts([sample["raw_record"] for sample in page["samples"]])
        result["native_layout"] = dict(
            status=layout["status"],
            widths=[c["column_count"] for c in layout["candidates"]],
        )
        result["accepted_suggestions"] = sum(
            proposals.get(i) == target for i, target in roles.items()
        )
        result["selection"] = "flow" if schema.automatic else "explicit"
    service = RegistrationService(path)
    history = ReprocessingService(path)
    versions = []
    before = evidence(path)
    previous = {}
    for version in ("1.0.0", "1.1.0"):
        settings = ParserSettings(
            parser_id,
            "Offline evaluation",
            version,
            "network",
            "firewall" if name == FIREWALL else "connection",
            name.lower(),
            detector.get("prefix") or "",
            tuple(detector.get("contains", [])[:8]),
            True,
            True,
            schema,
        )
        try:
            draft = generate_parser(page, group_id, page["revision"], choices, settings)
        except GenerationError as error:
            return {**result, "blocked": error.code}, None
        review = Review(group_id, page["revision"], choices, settings, draft.digest)
        checked = service.test(review)
        if not checked["passed"]:
            return {
                **result,
                "blocked": "discovery_tests_failed",
                "control_hits": checked["potential_false_positives"],
                "parsed": checked["parsed"],
            }, None
        service.register(
            review,
            review_token=checked["review_token"],
            approved=True,
            acknowledge_warnings=True,
            acknowledge_semantic_risk=True,
        )
        activate(path, parser_id, "activate", version)
        if version == "1.0.0":
            frozen = load_snapshot(path).parsers
        summary = historical(
            path, history, group_id, parser_id, observations, previous, draft.digest
        )
        versions.append(
            {
                "version": version,
                "definition_sha256": draft.digest,
                "tested": checked["parsed"],
                **summary,
            }
        )
    activate(path, parser_id, "rollback", None)
    if (
        load_snapshot(path).parsers[parser_id]().version != "1.0.0"
        or evidence(path) != before
    ):
        raise AssertionError("Rollback or evidence preservation failure")
    if history.preview(group_id, parser_id)["skipped"] != len(page["samples"]):
        raise AssertionError("Duplicate processing after rollback")
    if not all(
        load_event(path, eid) == raw and verify_event(path, eid) == "verified"
        for eid, raw in previous.values()
    ):
        raise AssertionError("Prior event payload changed")
    return {**result, "versions": versions, "rollback": True, "preserved": True}, frozen


def evidence(path: Path) -> list:
    with closing(sqlite3.connect(path)) as db:
        return [
            db.execute("SELECT * FROM " + table + " ORDER BY rowid").fetchall()
            for table in ("unknown_samples", "unknown_groups", "unknown_retention")
        ]


def activate(path: Path, parser_id: str, action: str, version: str | None) -> None:
    change = prepare_change(path, parser_id, action, version, None, uuid4().hex)
    transition(path, replace(change, confirmed=True))


def historical(
    path: Path,
    service: ReprocessingService,
    group_id: str,
    parser_id: str,
    rows: list[Record],
    previous: dict,
    definition: str,
) -> dict:
    """Check normalized values, exact payload, retention, duplicate and version links."""
    before = path.read_bytes()
    preview = service.preview(group_id, parser_id)
    batch = preview["batch_id"]
    expected = {
        s["sample_id"]: service.inspect(batch, s["sample_id"])
        for s in preview["samples"]
        if s["event_id"]
    }
    if before != path.read_bytes() or preview["successful"] != preview["attempted"]:
        raise AssertionError("Unexpected discovery preview")
    saved = service.confirm(batch, confirmed=True, allow_repeat=bool(previous))
    with closing(sqlite3.connect(path)) as db:
        source = {
            sid: (line, when)
            for sid, line, when in db.execute(
                "SELECT sample_id,line_number,received_at FROM unknown_samples"
            )
        }
    for item in saved["samples"]:
        sid, eid = item["sample_id"], item["event_id"]
        payload = load_event(path, eid)
        event = json.loads(payload)
        info = provenance(path, eid)
        line, when = source[sid]
        record = rows[line - 1]
        if not all(
            (
                expected[sid] == event,
                info["parser_id"] == event["parser_id"] == parser_id,
                info["parser_version"]
                == event["parser_version"]
                == saved["parser_version"],
                verify_event(path, eid) == "verified",
                event["raw_log"] == record.raw,
                info["original_sha256"] == digest(record.raw),
                info["definition_sha256"] == definition == event["definition_sha256"],
                info["registry_revision"]
                == event["registry_revision"]
                == saved["registry_revision"],
                info["sample_id"] == sid,
                info["batch_id"] == batch,
                info["group_id"] == group_id,
                info["line_number"] == line,
                info["received_at"] == when,
                info["previous_event_id"] == previous.get(sid, (None,))[0],
                all(event[k] == v for k, v in record.fields.items()),
            )
        ):
            raise AssertionError("Derived event or provenance mismatch")
        if saved["repeat_count"] == 0:
            previous[sid] = (eid, payload)
    skipped = service.preview(group_id, parser_id)["skipped"]
    if skipped != len(expected):
        raise AssertionError("Duplicate prevention failed")
    return dict(
        saved=len(expected),
        verified=len(expected),
        skipped=skipped,
        linked=saved["repeat_count"],
    )


def score(
    name: str, held: dict[str, list[Record]], registry: ParserRegistry, adapted: bool
) -> dict:
    parser_id = "study-" + name.lower()
    detector = registry[parser_id]()
    targets = [
        replace(
            r,
            raw=named(name, r) if adapted else r.raw,
            expected=parser_id,
            fields=reference(name, r),
        )
        for r in held[name]
    ]
    controls = [r.raw for other, rows in held.items() if other != name for r in rows]
    return {
        **evaluate(
            targets,
            registry,
            selection=parser_id if detector.definition.explicit_only else "auto",
        ),
        "negative_controls": len(controls),
        "false_positives": sum(detector.detect(raw) for raw in controls),
    }
