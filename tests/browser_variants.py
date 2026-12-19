"""Offline inspection of related synthetic groups without revealing sample text."""

import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

from browser_generation import studio_controls


def check_variants(driver, server, cli: Path, temp: Path, shots: Path):
    source = (
        Path(__file__).resolve().parents[1] / "datasets/samples/structural-variants.txt"
    )
    _, find, click, resize, capture = studio_controls(driver, shots, "variants")
    db = temp / "variants.db"
    result = subprocess.run(
        [
            cli,
            "parse",
            source,
            "--parser",
            "auto",
            "--retain-unknown",
            "--unknown-retention",
            "representative",
            "--db",
            db,
        ],
        capture_output=True,
    )
    assert result.returncode == 1 and not result.stdout
    with closing(sqlite3.connect(db)) as conn:
        ids = dict(conn.execute("SELECT line_number,group_id FROM unknown_samples"))
    before = db.read_bytes()
    with server(cli, db) as origin:
        for line, label in [(1, "optional"), (6, "conflict")]:
            resize(1440, 960)
            driver.get(origin + "/#studio?group=" + ids[line])
            find(".studio-identity", ids[line][:12])
            click("Structure")
            if line == 1:
                find(".variant-evidence", "Optional")
                find(".variant-evidence", "different orders")
                find(".variant-list summary").click()
                find("table[aria-label='Structural variants']", "bytes")
            else:
                find(".variant-evidence", "Incompatible fields")
            assert not any(
                s in find("main").text for s in ("192.0.2.", "LAB-FW", "LAB-AUTH")
            )
            capture(label)
    assert db.read_bytes() == before
