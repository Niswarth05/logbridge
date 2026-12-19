"""Explicit, bounded reprocessing of retained evidence with reviewed registered parsers."""

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from threading import BoundedSemaphore, Lock
from time import monotonic
from uuid import uuid4

from logbridge.collector import parse_message
from logbridge.event import Event
from logbridge.parsers import ParseError, Parser
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.registry_runtime import snapshot
from logbridge.registry_state import RegistryError, active_versions
from logbridge.reprocessing_storage import find_batch, previous, save_batch
from logbridge.storage import connect_read_only
from logbridge.unknown_queries import sample_revision
from logbridge.unknown_storage import MAX_SAMPLES_PER_GROUP, has_unknown_groups

_MAX_PREVIEWS = 8
_MAX_BYTES = 32 * 1024 * 1024
_MAX_BATCH_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class _Preview:
    report: str
    payloads: dict[str, str]
    metadata: dict[str, str]
    evidence: str
    expires: float
    size: int


class _Miss(ParseError):
    """The selected detector did not recognize this record."""


def _parse(parser: Parser, sample: dict) -> Event:
    def detected(raw: str) -> Event:
        explicit = (
            isinstance(parser, DeclarativeParser) and parser.definition.explicit_only
        )
        if not explicit and not parser.detect(raw):
            raise _Miss()
        return parser.parse(raw)

    raw = sample["raw_record"]
    if sample["source_type"] == "collector":
        return parse_message(raw, detected)
    return detected(raw.decode("utf-8"))


def _evidence(
    db: sqlite3.Connection, group_id: str, parser_id: str, selected: list[str] | None
) -> tuple[dict, Parser, list[tuple[dict, str, str | None, bool]], str]:
    """Check original bytes before decoding and include source metadata and prior links in the binding."""
    group = (
        db.execute(
            "SELECT occurrences FROM unknown_groups WHERE group_id=?", (group_id,)
        ).fetchone()
        if has_unknown_groups(db)
        else None
    )
    if not group:
        raise RegistryError(
            "group_not_found",
            "Group is no longer retained. Refresh Parser Studio.",
            404,
        )
    registry = snapshot(db)
    state = active_versions(db).get(parser_id)
    if not state:
        raise RegistryError(
            "inactive_parser", "Select an active registered parser and preview again."
        )
    samples = [
        dict(r)
        for r in db.execute(
            """SELECT sample_id,raw_record,sha256,received_at,source_type,
         filename,line_number,sender_ip,sender_port,transport,session_id,reason FROM unknown_samples
         WHERE group_id=? ORDER BY received_at DESC,sample_id LIMIT ?""",
            (group_id, MAX_SAMPLES_PER_GROUP + 1),
        )
    ]
    ids = [s["sample_id"] for s in samples]
    if not 1 <= len(ids) <= MAX_SAMPLES_PER_GROUP or group[0] < len(ids):
        raise RegistryError("invalid_evidence", "Invalid retained sample count.")
    if selected is not None and (
        not 1 <= len(selected) <= len(ids)
        or len(set(selected)) != len(selected)
        or not set(selected) <= set(ids)
    ):
        raise RegistryError(
            "invalid_selection",
            "Select distinct retained samples from this group.",
            422,
        )
    header = {
        "group_id": group_id,
        "occurrences": group[0],
        "retained": len(ids),
        "unavailable": group[0] - len(ids),
        "sample_revision": sample_revision(ids),
        "parser_id": parser_id,
        "parser_version": state["version"],
        "definition_sha256": state["definition_sha256"],
        "registry_revision": registry.revision,
    }
    binding = sha256(json.dumps(header).encode())
    records = []
    for s in samples:
        raw = s["raw_record"]
        if not isinstance(raw, bytes) or sha256(raw).hexdigest() != s["sha256"]:
            raise RegistryError(
                "sample_integrity",
                "Original sample SHA-256 mismatch. Reprocessing blocked.",
            )
        meta = {
            k: v for k, v in s.items() if k not in ("sample_id", "raw_record", "sha256")
        }
        meta["original_sha256"] = s["sha256"]
        source = json.dumps(meta)
        binding.update(source.encode())
        if selected is not None and s["sample_id"] not in selected:
            continue
        prior, duplicate = previous(db, s["sample_id"], state["definition_sha256"])
        binding.update(json.dumps([s["sample_id"], prior, duplicate]).encode())
        records.append((s, source, prior, duplicate))
    return header, registry.parsers[parser_id](), records, binding.hexdigest()


def _prepare(
    db: sqlite3.Connection,
    group_id: str,
    parser_id: str,
    selected: list[str] | None,
    revision: str | None,
    version: str | None,
    registry_revision: int | None,
    ttl: float,
) -> _Preview:
    report, parser, records, evidence = _evidence(db, group_id, parser_id, selected)
    if (
        (revision is not None and report["sample_revision"] != revision)
        or (version is not None and report["parser_version"] != version)
        or (
            registry_revision is not None
            and report["registry_revision"] != registry_revision
        )
    ):
        raise RegistryError(
            "stale_selection",
            "Samples or parser selection changed. Refresh and preview again.",
        )
    payloads = {}
    metadata = {}
    items = []
    size = 0
    for sample, source, prior, duplicate in records:
        sid = sample["sample_id"]
        metadata[sid] = source
        size += len(source)
        item = {
            "sample_id": sid,
            "previous_event_id": prior,
            "event_id": None,
            "warnings": 0,
        }
        items.append(item)
        if duplicate:
            item.update(
                status="skipped", diagnostic="Already processed with this definition."
            )
            continue
        try:
            event = _parse(parser, sample)
        except _Miss:
            item.update(
                status="detection_miss",
                diagnostic="Detection conditions did not match.",
            )
        except (ParseError, UnicodeError):
            item.update(
                status="parse_failure", diagnostic="Record failed parser validation."
            )
        else:
            event_id = str(event.event_id)
            payloads[event_id] = json.dumps(event.to_dict())
            size += len(payloads[event_id])
            item.update(
                status="success",
                diagnostic="Previously processed with another definition."
                if prior
                else "Parsed.",
                event_id=event_id,
                warnings=len(event.validation_warnings),
            )
        if size > _MAX_BATCH_BYTES:
            raise RegistryError(
                "preview_too_large", "Select fewer samples to preview.", 413
            )
    misses = sum(i["status"] == "detection_miss" for i in items)
    failures = sum(i["status"] == "parse_failure" for i in items)
    report.update(
        batch_id=str(uuid4()),
        attempted=len(items),
        successful=len(payloads),
        failed=misses + failures,
        skipped=sum(i["status"] == "skipped" for i in items),
        detection_misses=misses,
        parse_failures=failures,
        warnings=sum(i["warnings"] for i in items),
        previously_processed=sum(bool(i["previous_event_id"]) for i in items),
        repeat_count=sum(bool(i["previous_event_id"] and i["event_id"]) for i in items),
        samples=items,
    )
    encoded = json.dumps(report)
    return _Preview(
        encoded, payloads, metadata, evidence, monotonic() + ttl, size + len(encoded)
    )


class ReprocessingService:
    """Keep complete preview inputs and results server-side until confirmed or expired."""

    def __init__(self, path: Path, ttl_seconds: float = 600):
        self.path = path
        self._ttl = ttl_seconds
        self._lock = Lock()
        self._slots = BoundedSemaphore(2)
        self._pending: dict[str, _Preview] = {}

    def _prune(self) -> None:
        for key in list(self._pending):
            if self._pending[key].expires <= monotonic():
                del self._pending[key]

    def prune(self) -> None:
        """Release expired payloads on a timer as well as at access time."""
        with self._lock:
            self._prune()

    def preview(
        self,
        group_id: str,
        parser_id: str,
        *,
        sample_ids: list[str] | None = None,
        sample_revision: str | None = None,
        parser_version: str | None = None,
        registry_revision: int | None = None,
    ) -> dict:
        """Return counts and safe diagnostics only. No tables or events are written."""
        if not self._slots.acquire(blocking=False):
            raise RegistryError(
                "preview_busy", "Two previews are running. Retry shortly.", 429
            )
        try:
            with closing(connect_read_only(self.path)) as db:
                db.row_factory = sqlite3.Row
                db.execute("BEGIN")
                prepared = _prepare(
                    db,
                    group_id,
                    parser_id,
                    sample_ids,
                    sample_revision,
                    parser_version,
                    registry_revision,
                    self._ttl,
                )
            report = json.loads(prepared.report)
            if prepared.size > _MAX_BATCH_BYTES:
                raise RegistryError(
                    "preview_too_large", "Select fewer samples to preview.", 413
                )
            if prepared.payloads:
                with self._lock:
                    self._prune()
                    while (
                        len(self._pending) >= _MAX_PREVIEWS
                        or sum(p.size for p in self._pending.values()) + prepared.size
                        > _MAX_BYTES
                    ):
                        del self._pending[next(iter(self._pending))]
                    self._pending[report["batch_id"]] = prepared
            return report
        finally:
            self._slots.release()

    def _lookup(self, batch_id: str) -> _Preview | None:
        with self._lock:
            self._prune()
            return self._pending.get(batch_id)

    def inspect(self, batch_id: str, sample_id: str) -> dict:
        """Deliberately reveal one normalized preview, including its raw record."""
        prepared = self._lookup(batch_id)
        if prepared:
            for item in json.loads(prepared.report)["samples"]:
                if item["sample_id"] == sample_id and item["event_id"]:
                    return json.loads(prepared.payloads[item["event_id"]])
        raise RegistryError(
            "no_preview", "Preview unavailable. Preview the group again.", 404
        )

    def confirm(
        self, batch_id: str, *, confirmed: bool, allow_repeat: bool = False
    ) -> dict:
        """Pin the evidence under the writer lock and insert the exact preview payloads once."""
        if confirmed is not True:
            raise RegistryError(
                "confirmation_required", "Confirm this batch before saving.", 422
            )
        with (
            closing(
                sqlite3.connect(self.path.absolute().as_uri() + "?mode=rw", uri=True)
            ) as db,
            db,
        ):
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
            saved = find_batch(db, batch_id)
            if saved:
                return {**saved, "replayed": True}
            prepared = self._lookup(batch_id)
            if prepared is None:
                raise RegistryError(
                    "preview_expired",
                    "Preview expired or unavailable. Preview the group again.",
                    410,
                )
            report = json.loads(prepared.report)
            if report["repeat_count"] and allow_repeat is not True:
                raise RegistryError(
                    "repeat_required",
                    "Acknowledge creating events with another definition.",
                    422,
                )
            ids = [s["sample_id"] for s in report["samples"]]
            try:
                *_, current = _evidence(
                    db, report["group_id"], report["parser_id"], ids
                )
            except RegistryError as error:
                if error.code not in ("invalid_selection", "group_not_found"):
                    raise
                current = None
            if current != prepared.evidence:
                raise RegistryError(
                    "stale_preview",
                    "Evidence, previous results or registry changed. Preview again.",
                )
            if self._lookup(batch_id) is not prepared:
                raise RegistryError(
                    "preview_expired", "Preview expired. Preview the group again.", 410
                )
            save_batch(db, report, prepared.payloads, prepared.metadata)
            saved = find_batch(db, batch_id)
            if not saved:
                raise RegistryError("batch_failed", "Unable to record this batch.")
        with self._lock:
            self._pending.pop(batch_id, None)
        return {**saved, "replayed": False}
