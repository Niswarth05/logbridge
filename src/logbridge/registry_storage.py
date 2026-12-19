"""Insert-only SQLite archive of human-approved parser versions."""

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from logbridge.parser_generation import GeneratedParser
from logbridge.parsers.definition import (
    MAX_DEFINITION_BYTES,
    DefinitionError,
    parse_definition,
)
from logbridge.registry_state import RegistryError, active_versions, describe, revision
from logbridge.storage import connect_read_only

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS registered_parsers (
        parser_id TEXT NOT NULL, version TEXT NOT NULL, name TEXT NOT NULL,
        schema_version INTEGER NOT NULL CHECK(schema_version IN (1,2)),
        definition BLOB NOT NULL CHECK(typeof(definition)='blob' AND length(definition) BETWEEN 1 AND 65536),
        definition_sha256 TEXT NOT NULL CHECK(length(definition_sha256)=64),
        registered_at TEXT NOT NULL, origin TEXT NOT NULL, group_id TEXT NOT NULL,
        revision TEXT NOT NULL, test_summary TEXT NOT NULL, prefix TEXT NOT NULL,
        PRIMARY KEY(parser_id,version)
    )""",
    """CREATE INDEX IF NOT EXISTS registered_prefix ON registered_parsers(prefix)""",
    """CREATE TABLE IF NOT EXISTS parser_approvals (
        parser_id TEXT NOT NULL, version TEXT NOT NULL, approved_at TEXT NOT NULL,
        approval_status TEXT NOT NULL CHECK(approval_status='approved'),
        warnings_acknowledged INTEGER NOT NULL CHECK(warnings_acknowledged IN (0,1)),
        notes TEXT NOT NULL CHECK(length(notes)<=1000), request_hash TEXT NOT NULL UNIQUE,
        PRIMARY KEY(parser_id,version),
        FOREIGN KEY(parser_id,version) REFERENCES registered_parsers(parser_id,version)
    )""",
    """CREATE TABLE IF NOT EXISTS parser_audit (
        id INTEGER PRIMARY KEY, occurred_at TEXT NOT NULL, action TEXT NOT NULL,
        parser_id TEXT NOT NULL, version TEXT NOT NULL, definition_sha256 TEXT NOT NULL,
        result TEXT NOT NULL, origin TEXT NOT NULL,
        UNIQUE(parser_id,version,action),
        FOREIGN KEY(parser_id,version) REFERENCES registered_parsers(parser_id,version)
    )""",
)
_SUMMARY = """SELECT r.parser_id,r.version,r.name,r.schema_version,r.definition_sha256,
    r.registered_at,r.origin,r.group_id,r.revision,r.test_summary,a.approved_at,
    a.approval_status,a.warnings_acknowledged FROM registered_parsers r
    JOIN parser_approvals a USING(parser_id,version)"""


def has_registry(db: sqlite3.Connection) -> bool:
    """Detect pre-registry databases without creating tables."""
    return (
        db.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='registered_parsers'"
        ).fetchone()
        is not None
    )


def _summary(row: sqlite3.Row | None) -> dict:
    if row is None:
        raise RegistryError("incomplete_registration", "Approval record missing.")
    result = dict(row)
    try:
        result["test_summary"] = json.loads(result["test_summary"])
    except (ValueError, TypeError, RecursionError) as error:
        raise RegistryError(
            "invalid_summary", "Stored test summary is invalid."
        ) from error
    result["warnings_acknowledged"] = bool(result["warnings_acknowledged"])
    result["active"] = False
    return result


def list_registered(
    path: Path, limit: int = 20, offset: int = 0, parser_id: str | None = None
) -> dict:
    """List approved versions newest first. Older databases have an empty registry."""
    if not 1 <= limit <= 50 or not 0 <= offset < 2**63:
        raise RegistryError(
            "invalid_page", "Use a limit of 1–50 and a nonnegative offset.", 422
        )
    result = {"total": 0, "limit": limit, "offset": offset, "parsers": []}
    with closing(connect_read_only(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        current = revision(db)
        result["registry_revision"] = current
        if has_registry(db):
            versions = active_versions(db)
            where = " WHERE r.parser_id=?" if parser_id is not None else ""
            args = (parser_id,) if parser_id is not None else ()
            result["total"] = db.execute(
                "SELECT count(*) FROM registered_parsers r" + where, args
            ).fetchone()[0]
            rows = db.execute(
                _SUMMARY
                + where
                + " ORDER BY r.registered_at DESC,r.parser_id,r.version LIMIT ? OFFSET ?",
                (*args, limit, offset),
            )
            result["parsers"] = [
                describe(_summary(row), versions, current) for row in rows
            ]
    return result


def _payload(db: sqlite3.Connection, key: tuple[str, str]) -> tuple[bytes, str]:
    row = None
    if has_registry(db):
        row = db.execute(
            "SELECT substr(definition,1,?),definition_sha256 FROM registered_parsers WHERE parser_id=? AND version=?",
            (MAX_DEFINITION_BYTES + 1, *key),
        ).fetchone()
    if row is None:
        raise RegistryError(
            "version_not_found", "Registered parser version not found.", 404
        )
    return row[0], row[1]


def _valid(payload: bytes, digest: str, key: tuple[str, str]) -> bool:
    if (
        not isinstance(payload, bytes)
        or len(payload) > MAX_DEFINITION_BYTES
        or sha256(payload).hexdigest() != digest
    ):
        return False
    try:
        parsed = parse_definition(payload)
    except DefinitionError:
        return False
    return (parsed.parser_id, parsed.version) == key


def verify_registered(path: Path, parser_id: str, version: str) -> dict:
    """Hash the stored bytes before interpreting any JSON."""
    key = (parser_id, version)
    with closing(connect_read_only(path)) as db:
        payload, digest = _payload(db, key)
    return {
        "parser_id": parser_id,
        "version": version,
        "definition_sha256": digest,
        "verified": _valid(payload, digest, key),
    }


def _checked(db: sqlite3.Connection, key: tuple[str, str]) -> bytes:
    payload, digest = _payload(db, key)
    if not _valid(payload, digest, key):
        raise RegistryError(
            "integrity_mismatch",
            "Stored definition failed integrity verification. Export blocked.",
        )
    return payload


def export_registered(path: Path, parser_id: str, version: str) -> bytes:
    """Return the original checked JSON bytes without reserialization."""
    with closing(connect_read_only(path)) as db:
        return _checked(db, (parser_id, version))


def inspect_registered(path: Path, parser_id: str, version: str) -> dict:
    """Return definition, approval and audit history from a consistent snapshot."""
    with closing(connect_read_only(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        key = (parser_id, version)
        payload = _checked(db, key)
        info = _summary(
            db.execute(
                _SUMMARY + " WHERE r.parser_id=? AND r.version=?", key
            ).fetchone()
        )
        info["definition"] = json.loads(payload)
        info["notes"] = db.execute(
            "SELECT notes FROM parser_approvals WHERE parser_id=? AND version=?", key
        ).fetchone()[0]
        info["history"] = [
            dict(row)
            for row in db.execute(
                "SELECT occurred_at,action,parser_id,version,definition_sha256,result,origin FROM parser_audit WHERE parser_id=? AND version=? ORDER BY id",
                key,
            )
        ]
        return describe(info, active_versions(db), revision(db))


def existing_registration(
    db: sqlite3.Connection, key: tuple[str, str], request_hash: str
) -> dict | None:
    """Allow only an exact repeat of an already committed request."""
    if not has_registry(db):
        return None
    row = db.execute(
        "SELECT request_hash FROM parser_approvals WHERE parser_id=? AND version=?", key
    ).fetchone()
    if row is None:
        return None
    if row[0] != request_hash:
        raise RegistryError(
            "duplicate_version",
            "This parser ID and version are registered. Choose a new version.",
        )
    _checked(db, key)
    item = _summary(
        db.execute(_SUMMARY + " WHERE r.parser_id=? AND r.version=?", key).fetchone()
    )
    return describe(item, active_versions(db), revision(db))


def legacy_registry(db: sqlite3.Connection) -> bool:
    """Recognize the shipped v1-only table constraint."""
    row = db.execute(
        "SELECT sql FROM sqlite_schema WHERE type='table' AND name='registered_parsers'"
    ).fetchone()
    return bool(row and "CHECK(schema_version=1)" in row[0])


def upgrade_registry(db: sqlite3.Connection) -> None:
    """Widen just the version check inside the registration transaction."""
    if not legacy_registry(db):
        return
    if db.execute("""SELECT 1 FROM sqlite_schema WHERE tbl_name='registered_parsers'
            AND type IN ('index','trigger') AND sql IS NOT NULL AND name!='registered_prefix'""").fetchone():
        raise RegistryError(
            "custom_registry",
            "Review custom indexes or triggers before upgrading the registry.",
        )
    db.execute(
        _SCHEMA[0].replace("IF NOT EXISTS registered_parsers", "registry_upgrade")
    )
    db.execute("INSERT INTO registry_upgrade SELECT * FROM registered_parsers")
    db.execute("DROP TABLE registered_parsers")
    db.execute("ALTER TABLE registry_upgrade RENAME TO registered_parsers")
    db.execute(_SCHEMA[1])


def detection_conflicts(
    db: sqlite3.Connection, draft: GeneratedParser, records: list[str]
) -> list[str]:
    """Check reviewed literals or flow shapes without enabling archived definitions."""
    if not has_registry(db) or draft.definition.explicit_only:
        return []
    current = draft.definition
    # V1 uses literal prefixes. Native detectors share the empty prefix bucket.
    rows = db.execute(
        """SELECT parser_id,version FROM registered_parsers
        WHERE prefix=? AND parser_id<>? ORDER BY parser_id,version LIMIT 257""",
        (current.prefix, current.parser_id),
    )
    conflicts = set()
    for n, row in enumerate(rows):
        if n >= 256:
            raise RegistryError(
                "collision_limit",
                "Too many versions share this prefix to check safely.",
            )
        other = parse_definition(_checked(db, (row[0], row[1])))
        if other.explicit_only:
            continue
        if current.schema_version == 2:
            if other.extraction.delimiter == current.extraction.delimiter and len(
                other.extraction.fields
            ) == len(current.extraction.fields):
                conflicts.add(other.parser_id)
            continue
        old, new = set(other.contains), set(current.contains)
        if (
            old <= new
            or new <= old
            or any(all(term in raw for term in old) for raw in records)
        ):
            conflicts.add(other.parser_id)
    return sorted(conflicts)


def insert_registration(
    db: sqlite3.Connection,
    draft: GeneratedParser,
    summary: dict,
    notes: str,
    ack: bool,
    request_hash: str,
) -> dict:
    """Insert all three records using the caller's immediate write transaction."""
    for sql in _SCHEMA:
        db.execute(sql)
    spec = draft.definition
    key = (spec.parser_id, spec.version)
    approved = datetime.now(UTC).isoformat()
    registered = datetime.now(UTC).isoformat()
    origin = "parser_studio"
    db.execute(
        """INSERT INTO registered_parsers
        (parser_id,version,name,schema_version,definition,definition_sha256,registered_at,origin,group_id,revision,test_summary,prefix)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            *key,
            spec.name,
            spec.schema_version,
            draft.payload,
            draft.digest,
            registered,
            origin,
            draft.group_id,
            draft.revision,
            json.dumps(summary),
            spec.prefix,
        ),
    )
    db.execute(
        """INSERT INTO parser_approvals
        (parser_id,version,approved_at,approval_status,warnings_acknowledged,notes,request_hash)
        VALUES (?,?,?,'approved',?,?,?)""",
        (*key, approved, ack, notes, request_hash),
    )
    db.executemany(
        """INSERT INTO parser_audit
        (occurred_at,action,parser_id,version,definition_sha256,result,origin)
        VALUES (?,?,?,?,?,'success',?)""",
        [
            (timestamp, action, *key, draft.digest, origin)
            for timestamp, action in (
                (approved, "approved"),
                (registered, "registered"),
            )
        ],
    )
    item = _summary(
        db.execute(_SUMMARY + " WHERE r.parser_id=? AND r.version=?", key).fetchone()
    )
    return describe(item, active_versions(db), revision(db))
