"""Synthetic demo databases must be fresh and independent."""

import sqlite3
from contextlib import closing
from functools import partial
from tempfile import mkdtemp

from scripts import demo


def test_seed_ignores_existing_database(tmp_path, monkeypatch):
    existing = tmp_path / "events.sqlite3"
    existing.write_bytes(b"keep this file")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DB", str(existing))
    monkeypatch.setattr(demo, "mkdtemp", partial(mkdtemp, dir=tmp_path))
    first = demo.seed()
    second = demo.seed()
    assert first.parent != second.parent
    assert existing.read_bytes() == b"keep this file"
    for path in (first, second):
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            assert db.execute("SELECT count(sha256) FROM events").fetchone() == (14,)
            assert db.execute("SELECT count(*) FROM unknown_samples").fetchone() == (
                11,
            )
            assert db.execute("SELECT count(*) FROM unknown_groups").fetchone() == (4,)
