"""Read the global revision and current versions from the append-only transition log."""

import sqlite3
from contextlib import closing
from pathlib import Path

from logbridge.storage import connect_read_only


class RegistryError(ValueError):
    """Safe registry error for local clients."""

    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(message)
        self.code = code
        self.status = status


def revision(db: sqlite3.Connection) -> int:
    """Legacy and approval-only databases start at revision zero."""
    if not db.execute(
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='parser_transitions'"
    ).fetchone():
        return 0
    return db.execute(
        "SELECT coalesce(max(revision),0) FROM parser_transitions"
    ).fetchone()[0]


def active_versions(db: sqlite3.Connection) -> dict[str, dict]:
    """Return at most 64 active IDs with the digest pinned when each was enabled."""
    if not revision(db):
        return {}
    rows = db.execute("""SELECT parser_id,target_version,definition_sha256,previous_version,previous_sha256
        FROM parser_transitions WHERE revision IN (
        SELECT max(revision) FROM parser_transitions GROUP BY parser_id)
        AND target_version IS NOT NULL LIMIT 65""")
    versions = {
        name: dict(
            version=version,
            definition_sha256=digest,
            rollback_version=prior,
            rollback_sha256=previous_digest,
        )
        for name, version, digest, prior, previous_digest in rows
    }
    if len(versions) > 64:
        raise RegistryError("active_limit", "Too many active parsers.")
    return versions


def describe(item: dict, versions: dict[str, dict], current: int) -> dict:
    """Annotate one approval without modifying its stored data."""
    state = versions.get(item["parser_id"], {})
    return {
        **item,
        "registry_revision": current,
        "active_version": state.get("version"),
        "active": state.get("version") == item["version"],
        "active_sha256": state.get("definition_sha256"),
        "rollback_version": state.get("rollback_version"),
        "rollback_sha256": state.get("rollback_sha256"),
    }


def history(path: Path, parser_id: str, limit: int = 20, offset: int = 0) -> dict:
    """Read a deterministic page of successful transitions and current state."""
    if not 1 <= limit <= 50 or not 0 <= offset < 2**63:
        raise RegistryError(
            "invalid_page", "Use a limit of 1–50 and a nonnegative offset.", 422
        )
    with closing(connect_read_only(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        if (
            not db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name='registered_parsers'"
            ).fetchone()
            or not db.execute(
                "SELECT 1 FROM registered_parsers WHERE parser_id=?", (parser_id,)
            ).fetchone()
        ):
            raise RegistryError("parser_not_found", "Registered parser not found.", 404)
        current = revision(db)
        result = {
            "parser_id": parser_id,
            "registry_revision": current,
            "current": active_versions(db).get(parser_id),
            "limit": limit,
            "offset": offset,
            "total": 0,
            "history": [],
        }
        if current:
            result["total"] = db.execute(
                "SELECT count(*) FROM parser_transitions WHERE parser_id=?",
                (parser_id,),
            ).fetchone()[0]
            result["history"] = [
                dict(row)
                for row in db.execute(
                    """SELECT revision,occurred_at,parser_id,action,
               previous_version,target_version,definition_sha256,previous_sha256
               FROM parser_transitions WHERE parser_id=? ORDER BY revision DESC LIMIT ? OFFSET ?""",
                    (parser_id, limit, offset),
                )
            ]
        return result
