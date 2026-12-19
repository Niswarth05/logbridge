"""Build a complete immutable parser selection from a single SQLite snapshot."""

import sqlite3
from contextlib import closing
from dataclasses import dataclass, replace
from functools import partial
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType

from logbridge.event import Event
from logbridge.parser_testing import DETECTION_CONTROLS
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.definition import (
    MAX_DEFINITION_BYTES,
    DefinitionError,
    ParserDefinition,
    parse_definition,
)
from logbridge.parsers.registry import MAX_CUSTOM_PARSERS, PARSERS, ParserRegistry
from logbridge.registry_state import RegistryError, active_versions, revision
from logbridge.registry_storage import has_registry
from logbridge.storage import connect_read_only


class _RegisteredParser(DeclarativeParser):
    def __init__(self, definition: ParserDefinition, digest: str, current: int):
        super().__init__(definition)
        self._digest = digest
        self._revision = current

    def parse(self, raw_log: str) -> Event:
        return replace(
            super().parse(raw_log),
            definition_sha256=self._digest,
            registry_revision=self._revision,
        )


@dataclass(frozen=True, slots=True)
class Snapshot:
    """Resolved factories, including explicit file definitions, for one revision."""

    revision: int
    parsers: ParserRegistry


def approved_definition(
    db: sqlite3.Connection, name: str, version: str, digest: str
) -> ParserDefinition:
    """Require a matching approval, both audit records and the exact checked bytes."""
    if name in PARSERS or name == "auto":
        raise RegistryError(
            "reserved_id", "Built-in and automatic parser IDs are reserved."
        )
    row = None
    if has_registry(db):
        row = db.execute(
            """SELECT substr(r.definition,1,?),r.definition_sha256,r.schema_version,
             (SELECT count(*) FROM parser_audit h WHERE h.parser_id=r.parser_id AND h.version=r.version
              AND h.action IN ('approved','registered') AND h.result='success'
              AND h.definition_sha256=r.definition_sha256)
             FROM registered_parsers r JOIN parser_approvals a USING(parser_id,version)
             WHERE r.parser_id=? AND r.version=? AND a.approval_status='approved'
              AND CASE WHEN json_valid(r.test_summary) THEN
                json_extract(r.test_summary,'$.passed')=1 AND
                (json_array_length(r.test_summary,'$.warnings')=0 OR a.warnings_acknowledged=1) END""",
            (MAX_DEFINITION_BYTES + 1, name, version),
        ).fetchone()
    if row is None:
        raise RegistryError("not_approved", "Approved parser version not found.", 404)
    raw, stored, schema, audits = row
    if (
        not isinstance(raw, bytes)
        or len(raw) > MAX_DEFINITION_BYTES
        or sha256(raw).hexdigest() != stored
        or stored != digest
        or schema not in (1, 2)
        or audits != 2
    ):
        raise RegistryError(
            "integrity_mismatch",
            "Definition or approval evidence changed. Check registry integrity.",
        )
    try:
        spec = parse_definition(raw)
    except DefinitionError as error:
        raise RegistryError(
            "invalid_definition", "Registered definition failed schema validation."
        ) from error
    if (spec.parser_id, spec.version, spec.schema_version) != (name, version, schema):
        raise RegistryError(
            "invalid_identity", "Definition identity does not match its registration."
        )
    return spec


def validate_selection(
    db: sqlite3.Connection, versions: dict[str, dict]
) -> dict[str, ParserDefinition]:
    """Reject known detection conflicts. Runtime auto selection still checks every match."""
    if len(versions) > MAX_CUSTOM_PARSERS:
        raise RegistryError(
            "active_limit", "At most 64 registered parsers may be active."
        )
    specs: dict[str, ParserDefinition] = {}
    for name, state in versions.items():
        spec = approved_definition(
            db, name, state["version"], state["definition_sha256"]
        )
        detector = DeclarativeParser(spec)
        terms = set(spec.contains)
        if any(detector.detect(record) for record in DETECTION_CONTROLS) or any(
            not spec.explicit_only
            and not other.explicit_only
            and other.prefix == spec.prefix
            and (
                spec.schema_version == 1
                or (
                    spec.extraction.delimiter == other.extraction.delimiter
                    and len(spec.extraction.fields) == len(other.extraction.fields)
                )
            )
            and (terms.issubset(other.contains) or terms.issuperset(other.contains))
            for other in specs.values()
        ):
            raise RegistryError(
                "detection_collision",
                "Detection conflicts with an active parser or a test control.",
            )
        specs[name] = spec
    return specs


def snapshot(db: sqlite3.Connection, base: ParserRegistry = PARSERS) -> Snapshot:
    """Resolve active factories inside the caller's read transaction."""
    current = revision(db)
    versions = active_versions(db)
    merged = dict(base)
    for name, spec in validate_selection(db, versions).items():
        if name in merged:
            raise RegistryError(
                "duplicate_id",
                "Duplicate file and registered parser ID. Remove the conflicting file.",
            )
        merged[name] = partial(
            _RegisteredParser, spec, versions[name]["definition_sha256"], current
        )
    return Snapshot(current, MappingProxyType(merged))


def load_snapshot(path: Path | None, base: ParserRegistry = PARSERS) -> Snapshot:
    """Pin a file or preview to one revision, including databases yet to be created."""
    if path is None or not path.exists():
        return Snapshot(0, MappingProxyType(dict(base)))
    with closing(connect_read_only(path)) as db:
        db.execute("BEGIN")
        return snapshot(db, base)
