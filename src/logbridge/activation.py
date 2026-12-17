"""Confirmed, revision-checked parser transitions with exact retry semantics."""

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from logbridge.parsers.declarative import DeclarativeParser
from logbridge.registry_runtime import validate_selection
from logbridge.registry_state import RegistryError, active_versions, revision
from logbridge.registry_storage import has_registry
from logbridge.storage import connect_read_only
from logbridge.unknown_queries import unrelated_controls

_SCHEMA = """CREATE TABLE IF NOT EXISTS parser_transitions(
    revision INTEGER PRIMARY KEY,
    occurred_at TEXT NOT NULL,
    parser_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK(action IN ('activate','switch','rollback','deactivate')),
    previous_version TEXT, target_version TEXT, previous_sha256 TEXT,
    definition_sha256 TEXT NOT NULL,
    request_id TEXT NOT NULL UNIQUE,
    FOREIGN KEY(parser_id,target_version) REFERENCES registered_parsers(parser_id,version),
    FOREIGN KEY(parser_id,previous_version) REFERENCES registered_parsers(parser_id,version)
)"""


@dataclass(frozen=True, slots=True)
class Change:
    """The precise operation confirmed by the caller, including the reviewed digest."""

    parser_id: str
    action: Literal["activate", "deactivate", "rollback"]
    version: str
    definition_sha256: str
    expected_revision: int
    request_id: str
    confirmed: bool


def _receipt(row: sqlite3.Row, replayed: bool) -> dict:
    return {**dict(row), "replayed": replayed}


def _find(db: sqlite3.Connection, request_id: str) -> sqlite3.Row | None:
    return db.execute(
        """SELECT revision,occurred_at,parser_id,action,previous_version,
        target_version,previous_sha256,definition_sha256 FROM parser_transitions WHERE request_id=?""",
        (request_id,),
    ).fetchone()


def transition(path: Path, change: Change) -> dict:
    """Serialize writers, validate the proposed selection, then append a single new revision."""
    if change.confirmed is not True:
        raise RegistryError(
            "confirmation_required", "Explicit confirmation is required.", 422
        )
    if (
        change.action not in ("activate", "deactivate", "rollback")
        or type(change.expected_revision) is not int
        or not 0 <= change.expected_revision < 2**63
        or not 1 <= len(change.request_id) <= 64
        or not change.request_id.isascii()
        or not change.request_id.isalnum()
    ):
        raise RegistryError(
            "invalid_change", "Check the request ID, action and revision.", 422
        )
    with (
        closing(sqlite3.connect(path.absolute().as_uri() + "?mode=rw", uri=True)) as db,
        db,
    ):
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        current = revision(db)
        prior = _find(db, change.request_id) if current else None
        if prior:
            action = "activate" if prior["action"] == "switch" else prior["action"]
            version = prior["target_version"] or prior["previous_version"]
            if (
                prior["parser_id"],
                action,
                version,
                prior["definition_sha256"],
                prior["revision"] - 1,
            ) != (
                change.parser_id,
                change.action,
                change.version,
                change.definition_sha256,
                change.expected_revision,
            ):
                raise RegistryError(
                    "request_conflict",
                    "The request ID was used for a different change.",
                )
            return _receipt(prior, True)
        if current != change.expected_revision:
            raise RegistryError(
                "stale_registry",
                "Registry changed. Refresh and review the current versions.",
            )
        versions = active_versions(db)
        name = change.parser_id
        old = versions.get(name, {})
        previous = old.get("version")
        target = change.version
        action = change.action
        if action == "deactivate":
            if (target, change.definition_sha256) != (
                previous,
                old.get("definition_sha256"),
            ):
                raise RegistryError("not_active", "The selected version is not active.")
            target = None
            # A damaged version must still be removable from service.
        else:
            if action == "rollback":
                if (target, change.definition_sha256) != (
                    old.get("rollback_version"),
                    old.get("rollback_sha256"),
                ):
                    raise RegistryError(
                        "no_rollback",
                        "Select the immediately preceding active version.",
                    )
            elif previous == target:
                raise RegistryError("already_active", "This version is already active.")
            elif previous:
                action = "switch"
            versions[name] = {
                "version": target,
                "definition_sha256": change.definition_sha256,
            }
            specs = validate_selection(db, versions)
            group_id = db.execute(
                "SELECT group_id FROM registered_parsers WHERE parser_id=? AND version=?",
                (name, target),
            ).fetchone()[0]
            detector = DeclarativeParser(specs[name])
            if any(detector.detect(raw) for raw in unrelated_controls(db, group_id)):
                raise RegistryError(
                    "detection_collision",
                    "The rule matches another retained group. Review its detection settings.",
                )
        db.execute(_SCHEMA)
        db.execute(
            "CREATE INDEX IF NOT EXISTS transitions_by_parser ON parser_transitions(parser_id,revision DESC)"
        )
        db.execute(
            """INSERT INTO parser_transitions
            (revision,occurred_at,parser_id,action,previous_version,target_version,previous_sha256,definition_sha256,request_id)
            VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                current + 1,
                datetime.now(UTC).isoformat(),
                name,
                action,
                previous,
                target,
                old.get("definition_sha256"),
                change.definition_sha256,
                change.request_id,
            ),
        )
        saved = _find(db, change.request_id)
        if saved is None:
            raise RegistryError(
                "transition_failed", "The registry change could not be recorded."
            )
        return _receipt(saved, False)


def prepare_change(
    path: Path,
    name: str,
    action: str,
    version: str | None,
    expected_revision: int | None,
    request_id: str,
) -> Change:
    """Resolve CLI shorthand at the reviewed revision before prompting for confirmation."""

    with closing(connect_read_only(path)) as db:
        db.execute("BEGIN")
        current = revision(db)
        expected = current if expected_revision is None else expected_revision
        if not 0 <= expected <= current:
            raise RegistryError("invalid_revision", "Invalid registry revision.")
        if action == "activate":
            row = (
                db.execute(
                    "SELECT definition_sha256 FROM registered_parsers WHERE parser_id=? AND version=?",
                    (name, version),
                ).fetchone()
                if has_registry(db)
                else None
            )
            if not row:
                raise RegistryError(
                    "version_not_found", "Registered version not found.", 404
                )
            digest = row[0]
        else:
            row = (
                db.execute(
                    """SELECT target_version,definition_sha256,previous_version,previous_sha256
                FROM parser_transitions WHERE parser_id=? AND revision<=? ORDER BY revision DESC LIMIT 1""",
                    (name, expected),
                ).fetchone()
                if current
                else None
            )
            if not row or not row[0]:
                raise RegistryError("not_active", "This parser is inactive.")
            version, digest = row[2:] if action == "rollback" else row[:2]
            if not version:
                raise RegistryError(
                    "no_rollback", "No previous active version to restore."
                )
        return Change(name, action, version, digest, expected, request_id, False)
