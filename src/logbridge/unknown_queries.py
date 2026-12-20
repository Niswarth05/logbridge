"""Read-only, value-free discovery projections for Parser Studio."""

import sqlite3
from collections import OrderedDict
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from threading import Lock

from logbridge.candidate_mapping import MAPPING_TARGETS, suggest_mappings
from logbridge.mapping_validation import mapping_report
from logbridge.parser_generation import detection_options
from logbridge.registry_storage import has_registry
from logbridge.storage import connect_read_only, has_events_table
from logbridge.tabular import PositionSchema
from logbridge.unknown_analysis import analyze_page, native_layouts
from logbridge.unknown_storage import (
    MAX_SAMPLES_PER_GROUP,
    checked_sample,
    has_unknown_groups,
    inspect_unknown,
    list_group_page,
    load_group_page,
)


def sample_revision(ids: list[str]) -> str:
    """Identify the ordered retained sample set across Studio operations."""
    # Writers replace samples with new immutable IDs, even for identical bodies.
    return sha256("\n".join(ids).encode("utf-8")).hexdigest()


def _summary(report: dict) -> dict:
    return {
        "layout": report["layout"],
        "analysis_status": report["status"],
        "field_count": len(report["fields"]),
        "key_preview": [f["key"] for f in report["fields"] if "key" in f][:3],
        "distinct_samples": report["distinct_samples"],
        "duplicate_samples": report["duplicate_samples"],
        "delimiter": report.get("delimiter"),
    }


class DiscoveryIndex:
    """Keep at most 256 compact summaries per app, never samples or values."""

    def __init__(self, database: Path):
        self.database = database
        self._summaries: OrderedDict[str, dict] = OrderedDict()
        self._lock = Lock()

    def _describe(self, db: sqlite3.Connection, group: dict) -> dict:
        ids = db.execute(
            """SELECT sample_id FROM unknown_samples WHERE group_id = ?
               ORDER BY received_at DESC, sample_id LIMIT ?""",
            (group["group_id"], MAX_SAMPLES_PER_GROUP),
        )
        revision = sample_revision([row[0] for row in ids])
        with self._lock:
            summary = self._summaries.get(revision)
        if summary is None:
            page = load_group_page(db, group["group_id"], MAX_SAMPLES_PER_GROUP, 0)
            if page is None:
                raise sqlite3.DatabaseError("Missing group in snapshot")
            summary = _summary(analyze_page(page))
            with self._lock:
                self._summaries[revision] = summary
                if len(self._summaries) > 256:
                    self._summaries.popitem(last=False)
        return {**group, **summary, "revision": revision}

    def groups(self, limit: int, offset: int, query: str) -> dict:
        """Analyze only new or changed groups on the requested page."""
        with closing(connect_read_only(self.database)) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            page = list_group_page(db, limit, offset, query)
            count = page["total"]
            if query and page["retention"]["max_groups"] is not None:
                count = db.execute("SELECT count(*) FROM unknown_groups").fetchone()[0]
            page["groups"] = [self._describe(db, row) for row in page["groups"]]
        return {**page, "group_count": count, "limit": limit, "offset": offset}


def retained_group(database: Path, group_id: str) -> dict | None:
    """Read the bounded sample set once so each response has one revision."""
    page = inspect_unknown(database, group_id, limit=MAX_SAMPLES_PER_GROUP)
    if page is None:
        return None
    if page["total"] != len(page["samples"]):
        raise sqlite3.DatabaseError("Invalid sample count")
    page["revision"] = sample_revision([s["sample_id"] for s in page["samples"]])
    return page


def overview(page: dict) -> dict:
    """Return the group metadata with its structural status."""
    report = analyze_page(page)
    return {
        **page["group"],
        **_summary(report),
        "warnings": report["warnings"],
        "revision": page["revision"],
    }


def structure(page: dict) -> dict:
    """Allow only structural evidence, excluding even short stable literals."""
    report = analyze_page(page)
    field_keys = ("position", "key", "types", "support", "distinct_values", "stable")
    return {
        **{
            key: report[key]
            for key in (
                "group_id",
                "fingerprint_version",
                "status",
                "layout",
                "layout_support",
                "retained_samples",
                "distinct_samples",
                "duplicate_samples",
                "warnings",
                "delimiter_support",
                "key_support",
                "assignment",
                "delimiter",
            )
            if key in report
        },
        "revision": page["revision"],
        "native": native_layouts([s["raw_record"] for s in page["samples"]]),
        "fields": [
            {key: field[key] for key in field_keys if key in field}
            for field in report["fields"]
        ],
    }


def suggestions(page: dict, schema: PositionSchema | None = None) -> dict:
    """Attach observed types to abstentions from the same analysis as the mapper."""
    report = (
        mapping_report(page, schema)
        if schema
        else analyze_page(page, mapping_evidence=True)
    )
    result = suggest_mappings(report)
    for item in result["unresolved"]:
        item["types"] = report["fields"][item["position"]]["types"]
    return {
        "group_id": report["group_id"],
        "revision": page["revision"],
        "targets": list(MAPPING_TARGETS),
        "detection": detection_options(report)
        if schema is None
        else {
            "layout": "positional",
            "delimiter": schema.delimiter,
            "support": report["distinct_samples"],
            "column_count": len(report["fields"]),
            "mode": "flow" if schema.automatic else "explicit",
        },
        **result,
    }


def sample_page(page: dict, limit: int, offset: int) -> dict:
    """Expose raw records only for an explicit, paginated sample request."""
    columns = (
        "sample_id",
        "received_at",
        "source_type",
        "filename",
        "line_number",
        "transport",
        "sender_ip",
        "sender_port",
        "sha256",
        "raw_record",
    )
    return {
        "group_id": page["group"]["group_id"],
        "revision": page["revision"],
        "limit": limit,
        "offset": offset,
        "total": page["total"],
        "samples": [
            {key: sample[key] for key in columns}
            for sample in page["samples"][offset : offset + limit]
        ],
    }


def draft_snapshot(
    database: Path, group_id: str, parser_id: str, *, controls: bool
) -> tuple[dict | None, bool, list[str]]:
    """Read one group, check historical IDs and sample other groups in one snapshot."""
    with closing(connect_read_only(database)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        return load_draft_snapshot(db, group_id, parser_id, controls=controls)


def load_draft_snapshot(
    db: sqlite3.Connection, group_id: str, parser_id: str, *, controls: bool
) -> tuple[dict | None, bool, list[str]]:
    """Read generation inputs within the caller's transaction, including registration."""
    if not has_unknown_groups(db):
        return None, False, []
    page = load_group_page(db, group_id, MAX_SAMPLES_PER_GROUP, 0)
    if page is None:
        return None, False, []
    page["revision"] = sample_revision([s["sample_id"] for s in page["samples"]])
    # Related evidence can veto a requirement but cannot add a draft assignment.
    if analyze_page(page)["layout"] == "key_value":
        comparison = _compare(db, page)
        page["optional_keys"] = {
            item["key"]
            for family in comparison["families"]
            for item in family["optional_mappings"]
        }
    used = (
        has_events_table(db)
        and not (
            has_registry(db)
            and db.execute(
                "SELECT 1 FROM registered_parsers WHERE parser_id=? LIMIT 1",
                (parser_id,),
            ).fetchone()
        )
        and db.execute(
            """SELECT 1 FROM events WHERE CASE WHEN json_valid(event_json)
           THEN json_extract(event_json,'$.parser_id') END = ? LIMIT 1""",
            (parser_id,),
        ).fetchone()
        is not None
    )
    return page, used, unrelated_controls(db, group_id) if controls else []


def unrelated_controls(db: sqlite3.Connection, group_id: str) -> list[str]:
    """Use one recent example from each of at most 32 other retained groups."""
    if not has_unknown_groups(db):
        return []
    ids = db.execute(
        """SELECT group_id FROM unknown_groups WHERE group_id != ?
                          ORDER BY last_seen DESC,group_id LIMIT 32""",
        (group_id,),
    )
    unrelated = []
    for row in ids:
        sample = db.execute(
            """SELECT raw_record,sha256 FROM unknown_samples WHERE group_id=?
                     ORDER BY received_at DESC,sample_id LIMIT 1""",
            (row[0],),
        ).fetchone()
        if sample:
            unrelated.append(checked_sample(*sample))
    return unrelated


def variant_report(database: Path, group_id: str) -> dict | None:
    """Compare immutable samples from one snapshot. Never report partial associations."""
    with closing(connect_read_only(database)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        if not has_unknown_groups(db):
            return None
        page = load_group_page(db, group_id, MAX_SAMPLES_PER_GROUP, 0)
        if not page:
            return None
        return _compare(db, page)


def _compare(db: sqlite3.Connection, page: dict) -> dict:
    from logbridge.structural_groups import ComparisonLimit, summarize

    group_id = page["group"]["group_id"]
    local = [(group_id, row["raw_record"]) for row in page["samples"]]
    rows = db.execute(
        "SELECT group_id,raw_record,sha256 FROM unknown_samples WHERE group_id != ? LIMIT 4097",
        (group_id,),
    )
    samples = local.copy()
    remaining = 4 * 1024**2
    truncated = False
    for key, raw, digest in rows:
        remaining -= len(raw)
        if remaining < 0 or len(samples) >= 4096:
            truncated = True
            break
        samples.append((key, checked_sample(raw, digest)))
    try:
        report = summarize(local if truncated else samples, group_id)
    except ComparisonLimit:
        truncated = True
        report = summarize(local, group_id)
    return {
        "group_id": group_id,
        "revision": sample_revision([s["sample_id"] for s in page["samples"]]),
        "local_only": truncated,
        "retained": len(local),
        "evictions": page["group"]["occurrences"] - len(local),
        **report,
    }
