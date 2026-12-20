"""Bounded SQLite retention for records rejected by every format detector."""

import sqlite3
from collections import OrderedDict
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING, Literal
from uuid import uuid4

from logbridge.fingerprint import FINGERPRINT_VERSION, structural_fingerprint
from logbridge.parsers import ParseError
from logbridge.records import MAX_RECORD_BYTES
from logbridge.storage import connect_read_only

if TYPE_CHECKING:
    from logbridge.structural_groups import Shape

MAX_SAMPLES_PER_GROUP = 16

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS unknown_groups (
        group_id TEXT PRIMARY KEY NOT NULL,
        fingerprint TEXT NOT NULL,
        fingerprint_version INTEGER NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        occurrences INTEGER NOT NULL CHECK (occurrences > 0),
        UNIQUE (fingerprint_version, fingerprint)
    )""",
    """CREATE INDEX IF NOT EXISTS unknown_groups_recent
        ON unknown_groups (last_seen DESC, group_id)""",
    """CREATE TABLE IF NOT EXISTS unknown_samples (
        sample_id TEXT PRIMARY KEY NOT NULL,
        group_id TEXT NOT NULL REFERENCES unknown_groups(group_id) ON DELETE CASCADE,
        raw_record BLOB NOT NULL CHECK (typeof(raw_record) = 'blob'
            AND length(raw_record) BETWEEN 1 AND 65536),
        sha256 TEXT NOT NULL,
        received_at TEXT NOT NULL,
        source_type TEXT NOT NULL CHECK (source_type IN ('file', 'collector')),
        filename TEXT,
        line_number INTEGER CHECK (line_number > 0),
        sender_ip TEXT,
        sender_port INTEGER CHECK (sender_port BETWEEN 0 AND 65535),
        transport TEXT CHECK (transport IN ('udp', 'tcp')),
        session_id TEXT,
        reason TEXT NOT NULL
    )""",
    """CREATE INDEX IF NOT EXISTS unknown_samples_recent
        ON unknown_samples (group_id, received_at DESC, sample_id)""",
    """CREATE TABLE IF NOT EXISTS unknown_retention (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        observations INTEGER NOT NULL,
        evicted_groups INTEGER NOT NULL,
        max_groups INTEGER NOT NULL,
        samples_per_group INTEGER NOT NULL
    )""",
)


@dataclass(frozen=True, slots=True)
class RetentionPolicy:
    """Limits applied to the entire unknown store on each retained observation."""

    max_groups: int = 128
    samples_per_group: int = 5
    strategy: Literal["latest", "representative"] = "latest"

    def __post_init__(self) -> None:
        if type(self.max_groups) is not int or not 1 <= self.max_groups <= 256:
            raise ValueError("--unknown-max-groups must be between 1 and 256")
        if self.strategy not in ("latest", "representative"):
            raise ValueError("Choose latest or representative retention.")
        count = self.samples_per_group
        if type(count) is not int or not 1 <= count <= MAX_SAMPLES_PER_GROUP:
            raise ValueError(
                f"--unknown-samples-per-group must be between 1 and {MAX_SAMPLES_PER_GROUP}"
            )


class UnknownStore:
    """Use the ingestion connection, with a separate transaction per unknown."""

    def __init__(self, connection: sqlite3.Connection, policy: RetentionPolicy):
        self._db = connection
        self._policy = policy
        self._profiles: OrderedDict[tuple[str, bytes], Shape] = OrderedDict()
        connection.execute("PRAGMA foreign_keys = ON")
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            for statement in _SCHEMA:
                connection.execute(statement)
            connection.execute(
                """INSERT OR IGNORE INTO unknown_retention
                   VALUES (1, 0, 0, ?, ?)""",
                (policy.max_groups, policy.samples_per_group),
            )

    def retain(
        self,
        raw: bytes,
        *,
        received_at: datetime,
        source_type: Literal["file", "collector"],
        filename: str | None = None,
        line_number: int | None = None,
        sender_ip: str | None = None,
        sender_port: int | None = None,
        transport: str | None = None,
        session_id: str | None = None,
    ) -> None:
        """Save a zero-match observation only if it is one bounded text record."""
        if len(raw) > MAX_RECORD_BYTES:
            return
        try:
            fingerprint = structural_fingerprint(raw.decode("utf-8"))
        except (UnicodeDecodeError, ParseError):
            return
        if received_at.utcoffset() is None:
            raise ValueError("observation time must be timezone-aware")
        timestamp = received_at.astimezone(UTC).isoformat(timespec="microseconds")
        group_id = f"v{FINGERPRINT_VERSION}-{fingerprint}"
        sample_id = str(uuid4())
        digest = sha256(raw).hexdigest()
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute(
                """INSERT INTO unknown_groups
                   (group_id, fingerprint, fingerprint_version, first_seen, last_seen, occurrences)
                   VALUES (?, ?, ?, ?, ?, 1)
                   ON CONFLICT(group_id) DO UPDATE SET
                       first_seen = min(first_seen, excluded.first_seen),
                       last_seen = max(last_seen, excluded.last_seen),
                       occurrences = occurrences + 1""",
                (group_id, fingerprint, FINGERPRINT_VERSION, timestamp, timestamp),
            )
            self._db.execute(
                """INSERT INTO unknown_samples
                   (sample_id, group_id, raw_record, sha256, received_at, source_type,
                    filename, line_number, sender_ip, sender_port, transport, session_id, reason)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unrecognized format')""",
                (
                    sample_id,
                    group_id,
                    raw,
                    digest,
                    timestamp,
                    source_type,
                    filename,
                    line_number,
                    sender_ip,
                    sender_port,
                    transport,
                    session_id,
                ),
            )
            self._apply_limits(group_id)

    def _trim_representatives(self, group_id: str, limit: int) -> None:
        # Read at most the previous budget plus the new observation, under the write lock.
        from logbridge.structural_groups import describe, representatives

        rows = self._db.execute(
            """SELECT sample_id,raw_record,sha256 FROM unknown_samples WHERE group_id=?
             ORDER BY received_at DESC, sha256, rowid DESC LIMIT ?""",
            (group_id, MAX_SAMPLES_PER_GROUP + 1),
        ).fetchall()
        if len(rows) <= limit:
            return
        # Cache value-free shapes across interleaved windows. The digest excludes one
        # record terminator for comparison. The stored digest still covers every byte.
        profiles = []
        for _, raw, digest in rows:
            text = checked_sample(raw, digest)
            body = (
                text.removesuffix("\r\n")
                if text.endswith("\r\n")
                else text.removesuffix("\n")
            )
            key = sha256(body.encode("utf-8")).digest()
            cache_key = (group_id, key)
            shape = self._profiles.get(cache_key)
            if shape is None:
                shape = describe(body, group_id.removeprefix("v1-"))
                self._profiles[cache_key] = shape
                if len(self._profiles) > 256:
                    self._profiles.popitem(last=False)
            else:
                self._profiles.move_to_end(cache_key)
            profiles.append((key, shape))
        keep = representatives(profiles, limit)
        self._db.executemany(
            "DELETE FROM unknown_samples WHERE sample_id=?",
            [(row[0],) for index, row in enumerate(rows) if index not in keep],
        )

    def _apply_limits(self, group_id: str) -> None:
        # Cascades remove samples with their group. Use the same order for inspection.
        evictions = self._db.execute(
            """DELETE FROM unknown_groups WHERE group_id IN (
               SELECT group_id FROM unknown_groups ORDER BY last_seen DESC, group_id
               LIMIT -1 OFFSET ?)""",
            (self._policy.max_groups,),
        ).rowcount
        limit = self._policy.samples_per_group
        previous = self._db.execute(
            "SELECT samples_per_group FROM unknown_retention WHERE id = 1"
        ).fetchone()[0]
        # Another writer may have used a larger limit since our last observation.
        groups = [group_id]
        if limit < previous:
            groups = [
                row[0]
                for row in self._db.execute("SELECT group_id FROM unknown_groups")
            ]
        if self._policy.strategy == "representative":
            for key in groups:
                self._trim_representatives(key, limit)
        else:
            self._db.executemany(
                """DELETE FROM unknown_samples WHERE sample_id IN (
                   SELECT sample_id FROM unknown_samples WHERE group_id = ?
                   ORDER BY received_at DESC, sample_id LIMIT -1 OFFSET ?)""",
                ((key, limit) for key in groups),
            )
        self._db.execute(
            """UPDATE unknown_retention SET observations = observations + 1,
               evicted_groups = evicted_groups + ?, max_groups = ?, samples_per_group = ?
               WHERE id = 1""",
            (evictions, self._policy.max_groups, limit),
        )


_SUMMARY = """
    SELECT g.group_id, g.fingerprint, g.fingerprint_version, g.first_seen,
           g.last_seen, g.occurrences,
           (SELECT count(*) FROM unknown_samples s WHERE s.group_id = g.group_id)
               AS retained_samples
    FROM unknown_groups g
"""


def list_group_page(
    db: sqlite3.Connection, limit: int, offset: int, query: str = ""
) -> dict:
    """Read summary rows and database-wide counters in the caller's snapshot."""
    if not has_unknown_groups(db):
        return {
            "groups": [],
            "total": 0,
            "retention": {
                "observations": 0,
                "retained_samples": 0,
                "evicted_samples": 0,
                "evicted_groups": 0,
                "max_groups": None,
                "samples_per_group": None,
            },
        }
    counts = dict(
        db.execute(
            """SELECT observations, evicted_groups, max_groups, samples_per_group,
           (SELECT count(*) FROM unknown_samples) AS retained_samples
           FROM unknown_retention WHERE id = 1"""
        ).fetchone()
    )
    counts["evicted_samples"] = counts["observations"] - counts["retained_samples"]
    where = " WHERE instr(g.group_id, ?) > 0" if query else ""
    args = (query.lower(),) if query else ()
    total = db.execute(
        "SELECT count(*) FROM unknown_groups g" + where, args
    ).fetchone()[0]
    rows = db.execute(
        _SUMMARY + where + " ORDER BY g.last_seen DESC, g.group_id LIMIT ? OFFSET ?",
        (*args, limit, offset),
    )
    return {"groups": [dict(row) for row in rows], "total": total, "retention": counts}


def has_unknown_groups(db: sqlite3.Connection) -> bool:
    """Check for discovery tables without migrating legacy databases."""
    return (
        db.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='unknown_groups'"
        ).fetchone()
        is not None
    )


class SampleIntegrityError(sqlite3.DatabaseError):
    """Retained bytes cannot be used as evidence."""


def checked_sample(raw: bytes, digest: str) -> str:
    """Check exact retained bytes before using them for display or decisions."""
    if (
        not isinstance(raw, bytes)
        or not 1 <= len(raw) <= MAX_RECORD_BYTES
        or sha256(raw).hexdigest() != digest
    ):
        raise SampleIntegrityError("Retained sample integrity check failed.")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise SampleIntegrityError("Invalid retained sample encoding.") from error


def load_group_page(
    db: sqlite3.Connection, group_id: str, limit: int, offset: int
) -> dict | None:
    """Read one bounded page of retained samples in the caller’s snapshot."""
    group = db.execute(_SUMMARY + " WHERE g.group_id = ?", (group_id,)).fetchone()
    if group is None:
        return None
    rows = db.execute(
        """SELECT s.*, g.fingerprint_version FROM unknown_samples s
           JOIN unknown_groups g USING (group_id) WHERE s.group_id = ?
           ORDER BY s.received_at DESC, s.sample_id LIMIT ? OFFSET ?""",
        (group_id, limit, offset),
    )
    samples = []
    for row in rows:
        sample = dict(row)
        sample["raw_record"] = checked_sample(sample["raw_record"], sample["sha256"])
        samples.append(sample)
    return {
        "group": dict(group),
        "total": group["retained_samples"],
        "samples": samples,
    }


def inspect_unknown(
    path: Path, group_id: str | None = None, *, limit: int = 100, offset: int = 0
) -> dict | None:
    """Return a consistent read-only page, or None for an absent group."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("--limit must be between 1 and 100")
    if type(offset) is not int or not 0 <= offset < 2**63:
        raise ValueError("--offset must be a nonnegative SQLite integer")
    with closing(connect_read_only(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        if group_id is None:
            page = list_group_page(db, limit, offset)
        else:
            if not has_unknown_groups(db):
                return None
            page = load_group_page(db, group_id, limit, offset)
            if page is None:
                return None
    return {**page, "limit": limit, "offset": offset}
