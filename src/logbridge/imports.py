"""Bounded log previews and atomic import of server-side event payloads."""

import json
import re
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from threading import BoundedSemaphore, Lock
from time import monotonic
from uuid import uuid4

from logbridge.parsers import ParseError
from logbridge.parsers.registry import record_parser
from logbridge.registry_runtime import load_snapshot, snapshot
from logbridge.storage import (
    connect_read_only,
    connect_writer,
    initialize_event_table,
    insert_events,
)

_MAX_RECORD_BYTES = 64 * 1024
_MAX_RECORDS = 10_000
_MAX_PREVIEWS = 8
_MAX_PREVIEW_BYTES = 32 * 1024 * 1024
_MAX_SAMPLE_BYTES = 512 * 1024
_MAX_SAMPLE_EVENTS = 20
_MAX_ERRORS = 100
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_CREATE_IMPORTS = """
CREATE TABLE IF NOT EXISTS event_imports (
    import_id TEXT NOT NULL PRIMARY KEY,
    filename TEXT NOT NULL,
    file_sha256 TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    parser_mode TEXT NOT NULL,
    successful INTEGER NOT NULL,
    rejected INTEGER NOT NULL
)
"""
_CREATE_ITEMS = """
CREATE TABLE IF NOT EXISTS event_import_items (
    event_id TEXT NOT NULL PRIMARY KEY REFERENCES events(event_id),
    import_id TEXT NOT NULL REFERENCES event_imports(import_id),
    line_number INTEGER NOT NULL,
    UNIQUE (import_id, line_number)
)
"""


class ImportFailure(ValueError):
    """An import failure with a safe public code and message."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class _ImportEvent:
    event_id: str
    line_number: int
    payload: str


@dataclass(frozen=True, slots=True)
class _Preview:
    filename: str
    file_digest: str
    parser_mode: str
    records: list[_ImportEvent]
    rejected: int
    size: int
    expires_at: float
    registry_revision: int


def _has_imports(connection: sqlite3.Connection) -> bool:
    return (
        connection.execute(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'event_imports'"
        ).fetchone()
        is not None
    )


def _has_duplicate(connection: sqlite3.Connection, file_digest: str) -> bool:
    return (
        connection.execute(
            "SELECT 1 FROM event_imports WHERE file_sha256 = ? LIMIT 1", (file_digest,)
        ).fetchone()
        is not None
    )


def _duplicate_file() -> ImportFailure:
    return ImportFailure(409, "duplicate_file", "This file has already been imported.")


def _missing_preview() -> ImportFailure:
    return ImportFailure(
        404, "preview_not_found", "Import preview not found or expired."
    )


def _capacity() -> ImportFailure:
    return ImportFailure(
        429, "import_capacity", "Import capacity reached. Try again later."
    )


def _validate_file(payload: bytes, filename: str) -> None:
    if not filename.strip() or len(filename) > 255 or not filename.isprintable():
        raise ImportFailure(422, "invalid_upload", "Invalid upload filename.")
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ImportFailure(
            422, "invalid_upload", "The file must be UTF-8 text."
        ) from error
    if _CONTROL.search(text):
        raise ImportFailure(
            422,
            "invalid_upload",
            "The file must be UTF-8 text without binary control characters.",
        )


class ImportService:
    """Manage process-local previews and durable import provenance."""

    def __init__(self, database: Path, *, ttl_seconds: float = 600) -> None:
        self._database = database
        self._ttl_seconds = ttl_seconds
        self._lock = Lock()
        self._upload_slots = BoundedSemaphore(2)
        self._previews: dict[str, _Preview] = {}
        self._committing: set[str] = set()
        self._size = 0

    @contextmanager
    def upload_slot(self) -> Iterator[None]:
        """Reserve a concurrent upload slot before reading a request body."""
        if not self._upload_slots.acquire(blocking=False):
            raise _capacity()
        try:
            yield
        finally:
            self._upload_slots.release()

    def _drop(self, import_id: str) -> None:
        self._size -= self._previews.pop(import_id).size

    def _prune_locked(self) -> None:
        now = monotonic()
        expired = [
            import_id
            for import_id, preview in self._previews.items()
            if preview.expires_at <= now and import_id not in self._committing
        ]
        for import_id in expired:
            self._drop(import_id)

    def prune(self) -> None:
        """Release cached payloads for expired previews."""
        with self._lock:
            self._prune_locked()

    def _is_duplicate(self, file_digest: str) -> bool:
        try:
            connection = connect_read_only(self._database)
        except FileNotFoundError:
            return False
        with closing(connection):
            return _has_imports(connection) and _has_duplicate(connection, file_digest)

    def preview(
        self, payload: bytes, filename: str, parser_mode: str
    ) -> dict[str, object]:
        """Parse a UTF-8 upload within the caller's reserved upload slot."""
        _validate_file(payload, filename)
        selected = load_snapshot(self._database)
        if parser_mode != "auto" and parser_mode not in selected.parsers:
            raise ImportFailure(
                422, "invalid_parser", "Select an available parser or auto."
            )
        parse_record = record_parser(parser_mode, selected.parsers)
        records: list[_ImportEvent] = []
        diagnostics: list[dict[str, object]] = []
        sample: list[dict[str, object]] = []
        size = sample_size = rejected = warnings = 0
        with BytesIO(payload) as source:
            for line_number, raw in enumerate(source, start=1):
                if line_number > _MAX_RECORDS:
                    raise ImportFailure(
                        413, "import_too_large", "The file exceeds 10,000 records."
                    )
                try:
                    if len(raw) > _MAX_RECORD_BYTES:
                        raise ParseError("Record exceeds 64 KiB.")
                    event = parse_record(raw.decode("utf-8"))
                except ParseError as error:
                    rejected += 1
                    if len(diagnostics) < _MAX_ERRORS:
                        diagnostics.append(
                            {"line_number": line_number, "message": str(error)}
                        )
                    continue
                value = event.to_dict()
                serialized = json.dumps(value)
                size += len(serialized)
                if size > _MAX_PREVIEW_BYTES:
                    raise ImportFailure(
                        413,
                        "import_too_large",
                        "The normalized records exceed the preview storage limit.",
                    )
                warnings += len(event.validation_warnings)
                records.append(
                    _ImportEvent(str(event.event_id), line_number, serialized)
                )
                if (
                    len(sample) < _MAX_SAMPLE_EVENTS
                    and sample_size + len(serialized) <= _MAX_SAMPLE_BYTES
                ):
                    sample.append({"line_number": line_number, "event": value})
                    sample_size += len(serialized)

        file_digest = sha256(payload).hexdigest()
        duplicate = self._is_duplicate(file_digest)
        import_id = str(uuid4())
        with self._lock:
            self._prune_locked()
            if (
                len(self._previews) >= _MAX_PREVIEWS
                or self._size + size > _MAX_PREVIEW_BYTES
            ):
                raise _capacity()
            self._previews[import_id] = _Preview(
                filename,
                file_digest,
                parser_mode,
                records,
                rejected,
                size,
                monotonic() + self._ttl_seconds,
                selected.revision,
            )
            self._size += size

        return {
            "import_id": import_id,
            "total": len(records) + rejected,
            "successful": len(records),
            "rejected": rejected,
            "warnings": warnings,
            "events": sample,
            "errors": diagnostics,
            "duplicate": duplicate,
        }

    def _previous_commit(self, import_id: str) -> int | None:
        try:
            connection = connect_read_only(self._database)
        except FileNotFoundError:
            return None
        with closing(connection):
            if not _has_imports(connection):
                return None
            row = connection.execute(
                "SELECT successful FROM event_imports WHERE import_id = ?", (import_id,)
            ).fetchone()
        return row[0] if row is not None else None

    def _commit_batch(
        self, import_id: str, preview: _Preview, allow_duplicate: bool
    ) -> None:
        with closing(connect_writer(self._database)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                if snapshot(connection).revision != preview.registry_revision:
                    raise ImportFailure(
                        409,
                        "stale_registry",
                        "Parser selection changed. Reset and preview the file again.",
                    )
                initialize_event_table(connection)
                connection.execute(_CREATE_IMPORTS)
                connection.execute(_CREATE_ITEMS)
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS event_imports_file_sha256 ON event_imports (file_sha256)"
                )
                if not allow_duplicate and _has_duplicate(
                    connection, preview.file_digest
                ):
                    raise _duplicate_file()
                connection.execute(
                    """INSERT INTO event_imports
                       (import_id, filename, file_sha256, imported_at, parser_mode, successful, rejected)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        import_id,
                        preview.filename,
                        preview.file_digest,
                        datetime.now(UTC).isoformat(),
                        preview.parser_mode,
                        len(preview.records),
                        preview.rejected,
                    ),
                )
                insert_events(
                    connection,
                    ((record.event_id, record.payload) for record in preview.records),
                )
                connection.executemany(
                    "INSERT INTO event_import_items (event_id, import_id, line_number) VALUES (?, ?, ?)",
                    (
                        (record.event_id, import_id, record.line_number)
                        for record in preview.records
                    ),
                )

    def commit(self, import_id: str, *, allow_duplicate: bool) -> dict[str, object]:
        """Save the cached payloads, returning the previous result for a replay."""
        with self._lock:
            self._prune_locked()
            if import_id in self._committing:
                raise ImportFailure(
                    409, "import_in_progress", "This import is already in progress."
                )
            preview = self._previews.get(import_id)
            if preview is not None:
                if not preview.records:
                    raise ImportFailure(
                        422,
                        "no_successful_records",
                        "There are no successful records to import.",
                    )
                self._committing.add(import_id)

        if preview is None:
            previous = self._previous_commit(import_id)
            if previous is None:
                raise _missing_preview()
            return {"import_id": import_id, "committed": previous}

        committed = False
        try:
            self._commit_batch(import_id, preview, allow_duplicate)
            committed = True
        finally:
            with self._lock:
                self._committing.remove(import_id)
                if committed:
                    self._drop(import_id)
        return {"import_id": import_id, "committed": len(preview.records)}

    def cancel(self, import_id: str) -> None:
        """Discard an unused preview and its cached event payloads."""
        with self._lock:
            self._prune_locked()
            if import_id in self._committing:
                raise ImportFailure(
                    409, "import_in_progress", "This import is already in progress."
                )
            if import_id not in self._previews:
                raise _missing_preview()
            self._drop(import_id)


def load_import_provenance(path: Path, event_id: str) -> dict[str, object] | None:
    """Read import metadata separately from an event's digested payload."""
    with closing(connect_read_only(path)) as connection:
        if not _has_imports(connection):
            return None
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            """SELECT imports.*, items.line_number
               FROM event_import_items AS items
               JOIN event_imports AS imports ON imports.import_id = items.import_id
               WHERE items.event_id = ?""",
            (event_id,),
        ).fetchone()
    return dict(row) if row is not None else None
