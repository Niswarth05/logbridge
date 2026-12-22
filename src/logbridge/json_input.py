"""Bounded input shared by local definitions and independent labels."""

import json
import os
import stat
from pathlib import Path


def read_regular_file(path: Path, limit: int, label: str) -> bytes:
    """Read at most one byte beyond the limit from a regular local file."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError(f"{label} must be a regular file, without a symlink.")
        # Where available, enforce both constraints at open time too, so replacing
        # the path with a symlink or FIFO after lstat cannot redirect or hang a read.
        flags = (
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        with os.fdopen(os.open(path, flags), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError(f"{label} must be a regular file.")
            payload = stream.read(limit + 1)
    except OSError as error:
        raise ValueError(f"Cannot read the {label.lower()} file.") from error
    if len(payload) > limit:
        raise ValueError(f"{label} exceeds the {limit}-byte limit.")
    return payload


class _InvalidJSON(ValueError):
    """A safe, specific diagnostic from a JSON decoder hook."""


def decode_json(payload: bytes, label: str) -> object:
    """Reject ambiguous keys, nonstandard numbers and malformed text."""

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise _InvalidJSON(f"{label} contains a duplicate JSON key.")
        return result

    def invalid_number(_text: str) -> object:
        raise _InvalidJSON(f"{label} contains a nonstandard JSON number.")

    try:
        return json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=unique,
            parse_constant=invalid_number,
        )
    except _InvalidJSON:
        raise
    except (ValueError, RecursionError) as error:
        raise ValueError(f"{label} must contain valid UTF-8 JSON.") from error
