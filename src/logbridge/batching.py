"""Bounded write windows. Never hold a SQLite transaction while waiting for input."""

import sqlite3
from collections.abc import Callable, Sequence
from time import monotonic
from typing import Generic, TypeVar

DEFAULT_BATCH_SIZE = 25
DEFAULT_FLUSH_MS = 10
MAX_BATCH_SIZE = 100
MAX_FLUSH_MS = 1000
T = TypeVar("T")


def validate_window(size: int, flush_ms: int) -> None:
    """Apply identical limits at CLI and programmatic entry points."""
    if type(size) is not int or not 1 <= size <= MAX_BATCH_SIZE:
        raise ValueError(f"batch size must be between 1 and {MAX_BATCH_SIZE}")
    if type(flush_ms) is not int or not 1 <= flush_ms <= MAX_FLUSH_MS:
        raise ValueError(f"flush interval must be between 1 and {MAX_FLUSH_MS} ms")


class BatchWriter(Generic[T]):
    """Stage work in memory. The callback writes inside one caller-owned transaction.

    A failed flush leaves the batch available for failure accounting. The caller
    stops on error rather than replaying an uncertain commit.
    """

    def __init__(
        self,
        db: sqlite3.Connection,
        write: Callable[[sqlite3.Connection, Sequence[T]], None],
        size: int,
        flush_ms: int,
    ):
        validate_window(size, flush_ms)
        self.db = db
        self.write = write
        self.size = size
        self.interval = flush_ms / 1000
        self._pending: list[T] = []
        self._deadline = 0.0

    def __len__(self) -> int:
        return len(self._pending)

    def append(self, item: T) -> None:
        """Start the deadline at the first record. Never extend it on arrivals."""
        if len(self) >= self.size:
            raise BufferError("flush the full batch before appending")
        if not self._pending:
            self._deadline = monotonic() + self.interval
        self._pending.append(item)

    def wait(self, timeout: float) -> float:
        """Return a bounded queue wait, zero when a flush is due."""
        if not self._pending:
            return timeout
        if len(self) == self.size:
            return 0
        return min(timeout, max(0, self._deadline - monotonic()))

    def flush(self) -> Sequence[T]:
        """Return the committed records only after SQLite acknowledges the transaction."""
        if not self._pending:
            return ()
        if self.db.in_transaction:
            raise RuntimeError("batch writer requires its own transaction")
        items = tuple(self._pending)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.write(self.db, items)
        self._pending.clear()
        return items
