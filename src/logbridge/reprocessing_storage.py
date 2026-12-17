"""Append-only batch results and original observation metadata independent of retention."""

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from logbridge.registry_state import RegistryError
from logbridge.storage import connect_read_only, initialize_event_table, insert_events

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS reprocessing_batches (
    batch_id TEXT PRIMARY KEY NOT NULL,
    group_id TEXT NOT NULL, sample_revision TEXT NOT NULL, parser_id TEXT NOT NULL,
    parser_version TEXT NOT NULL, definition_sha256 TEXT NOT NULL, registry_revision INTEGER NOT NULL,
    reprocessed_at TEXT NOT NULL, occurrences INTEGER NOT NULL, retained INTEGER NOT NULL,
    attempted INTEGER NOT NULL, successful INTEGER NOT NULL, failed INTEGER NOT NULL,
    skipped INTEGER NOT NULL, warnings INTEGER NOT NULL, detection_misses INTEGER NOT NULL,
    parse_failures INTEGER NOT NULL, previously_processed INTEGER NOT NULL,
    repeat_count INTEGER NOT NULL, CHECK(attempted=successful+failed+skipped),
    FOREIGN KEY(parser_id, parser_version) REFERENCES registered_parsers(parser_id, version)
)""",
    """CREATE TABLE IF NOT EXISTS reprocessing_items (
    batch_id TEXT NOT NULL REFERENCES reprocessing_batches(batch_id),
    sample_id TEXT NOT NULL, definition_sha256 TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('success','skipped','detection_miss','parse_failure')),
    diagnostic TEXT NOT NULL, warnings INTEGER NOT NULL, event_id TEXT UNIQUE REFERENCES events(event_id),
    previous_event_id TEXT REFERENCES events(event_id), original_metadata TEXT NOT NULL,
    PRIMARY KEY(batch_id,sample_id), CHECK((status='success')=(event_id IS NOT NULL))
)""",
    """CREATE UNIQUE INDEX IF NOT EXISTS reprocessing_once ON reprocessing_items(sample_id,definition_sha256)
   WHERE event_id IS NOT NULL""",
    """CREATE INDEX IF NOT EXISTS reprocessing_sample ON reprocessing_items(sample_id) WHERE event_id IS NOT NULL""",
    """CREATE INDEX IF NOT EXISTS reprocessing_by_time ON reprocessing_batches(reprocessed_at DESC,batch_id)""",
    """CREATE INDEX IF NOT EXISTS reprocessing_by_group ON reprocessing_batches(group_id,reprocessed_at DESC,batch_id)""",
)


def _exists(db: sqlite3.Connection) -> bool:
    return (
        db.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='reprocessing_batches'"
        ).fetchone()
        is not None
    )


def previous(
    db: sqlite3.Connection, sample_id: str, digest: str
) -> tuple[str | None, bool]:
    """Find an exact duplicate or link to the latest event under a different definition."""
    if not _exists(db):
        return None, False
    row = db.execute(
        """SELECT event_id FROM reprocessing_items WHERE sample_id=?
        AND definition_sha256=? AND event_id IS NOT NULL""",
        (sample_id, digest),
    ).fetchone()
    if row:
        return row[0], True
    row = db.execute(
        """SELECT event_id FROM reprocessing_items WHERE sample_id=?
        AND event_id IS NOT NULL ORDER BY rowid DESC LIMIT 1""",
        (sample_id,),
    ).fetchone()
    return (row[0] if row else None), False


def save_batch(
    db: sqlite3.Connection,
    report: dict,
    payloads: dict[str, str],
    metadata: dict[str, str],
) -> None:
    """Use the caller's immediate transaction for schema, digests, observations and history."""
    initialize_event_table(db)
    for statement in _SCHEMA:
        db.execute(statement)
    db.execute(
        """INSERT INTO reprocessing_batches
        (batch_id,group_id,sample_revision,parser_id,parser_version,definition_sha256,registry_revision,
         reprocessed_at,occurrences,retained,attempted,successful,failed,skipped,warnings,detection_misses,
         parse_failures,previously_processed,repeat_count)
        VALUES (:batch_id,:group_id,:sample_revision,:parser_id,:parser_version,:definition_sha256,:registry_revision,
         :reprocessed_at,:occurrences,:retained,:attempted,:successful,:failed,:skipped,:warnings,:detection_misses,
         :parse_failures,:previously_processed,:repeat_count)""",
        {**report, "reprocessed_at": datetime.now(UTC).isoformat()},
    )
    insert_events(db, payloads.items())
    db.executemany(
        """INSERT INTO reprocessing_items
        (batch_id,sample_id,definition_sha256,status,diagnostic,warnings,event_id,previous_event_id,original_metadata)
        VALUES (?,?,?,?,?,?,?,?,?)""",
        (
            (
                report["batch_id"],
                row["sample_id"],
                report["definition_sha256"],
                row["status"],
                row["diagnostic"],
                row["warnings"],
                row["event_id"],
                row["previous_event_id"],
                metadata[row["sample_id"]],
            )
            for row in report["samples"]
        ),
    )


def find_batch(db: sqlite3.Connection, batch_id: str) -> dict | None:
    """Recover the committed result for idempotent confirmation, including after restart."""
    if not _exists(db):
        return None
    batch = db.execute(
        "SELECT * FROM reprocessing_batches WHERE batch_id=?", (batch_id,)
    ).fetchone()
    if batch is None:
        return None
    rows = db.execute(
        """SELECT sample_id,status,diagnostic,warnings,event_id,previous_event_id
              FROM reprocessing_items WHERE batch_id=? ORDER BY rowid""",
        (batch_id,),
    )
    return {
        **dict(batch),
        "unavailable": batch["occurrences"] - batch["retained"],
        "samples": [dict(r) for r in rows],
    }


def batch_detail(path: Path, batch_id: str) -> dict:
    """Return one completed batch with event references, excluding raw payloads."""
    with closing(connect_read_only(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        result = find_batch(db, batch_id)
        if result is None:
            raise RegistryError("batch_not_found", "Reprocessing batch not found.", 404)
        return result


def list_batches(
    path: Path, group_id: str | None = None, limit: int = 20, offset: int = 0
) -> dict:
    """Page history even if the original group has since been evicted."""
    if not 1 <= limit <= 50 or not 0 <= offset < 2**63:
        raise RegistryError(
            "invalid_page", "Use a limit of 1–50 and a nonnegative offset.", 422
        )
    page = {"limit": limit, "offset": offset, "total": 0, "batches": []}
    with closing(connect_read_only(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        if _exists(db):
            where = " WHERE group_id=?" if group_id else ""
            params = (group_id,) if group_id else ()
            page["total"] = db.execute(
                "SELECT count(*) FROM reprocessing_batches" + where, params
            ).fetchone()[0]
            page["batches"] = [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM reprocessing_batches"
                    + where
                    + " ORDER BY reprocessed_at DESC,batch_id LIMIT ? OFFSET ?",
                    (*params, limit, offset),
                )
            ]
    return page


def provenance(path: Path, event_id: str) -> dict | None:
    """Keep the original source distinct from live transport and import provenance."""
    with closing(connect_read_only(path)) as db:
        db.row_factory = sqlite3.Row
        if not _exists(db):
            return None
        row = db.execute(
            """SELECT b.batch_id,b.group_id,b.sample_revision,b.reprocessed_at,b.parser_id,
               b.parser_version,b.definition_sha256,b.registry_revision,i.sample_id,i.previous_event_id,i.original_metadata
               FROM reprocessing_items i JOIN reprocessing_batches b USING(batch_id) WHERE i.event_id=?""",
            (event_id,),
        ).fetchone()
        if not row:
            return None
        data = dict(row)
        source = json.loads(data.pop("original_metadata"))
        return {**data, **source}
