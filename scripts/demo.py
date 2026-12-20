"""Start the local dashboard on a new, private synthetic dataset."""

import argparse
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import mkdtemp

SAMPLES = Path(__file__).resolve().parents[1] / "datasets" / "samples"


def seed() -> Path:
    """Use the installed CLI and never open a caller-supplied database."""
    database = Path(mkdtemp(prefix="logbridge-demo-")) / "events.sqlite3"
    cli = [sys.executable, "-m", "logbridge"]
    target = ["--db", str(database)]
    for parser in ("ufw", "ssh", "nginx"):
        subprocess.run(
            [*cli, "parse", SAMPLES / f"{parser}.log", "--parser", parser, *target],
            check=True,
            stdout=subprocess.DEVNULL,
        )
    discovery = subprocess.run(
        [
            *cli,
            "parse",
            SAMPLES / "advanced-discovery.txt",
            "--parser",
            "auto",
            "--retain-unknown",
            *target,
        ],
        capture_output=True,
    )
    # Rejected lines are the intended input to Studio. Never ignore a write failure.
    if (
        discovery.returncode != 1
        or discovery.stderr.count(b"unrecognized format") != 11
    ):
        raise SystemExit("Unexpected discovery result. Check the synthetic fixtures.")
    groups = json.loads(subprocess.check_output([*cli, "unknown", "list", *target]))
    count = int(subprocess.check_output([*cli, "search", "--count", *target]))
    if count != 14 or sorted(g["retained_samples"] for g in groups["groups"]) != [
        2,
        3,
        3,
        3,
    ]:
        raise SystemExit("Demo data did not match the expected counts.")
    return database


def main() -> None:
    """Leave the private copy available for CLI inspection after shutdown."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Choose a port between 1 and 65535.")
    if (
        importlib.util.find_spec("fastapi") is None
        or importlib.util.find_spec("uvicorn") is None
    ):
        parser.error("Install the api extra first. See docs/quickstart.md.")
    db = seed()
    print("14 events, 4 unknown groups, 11 retained samples")
    print(f"Private demo database (kept on exit): {db}")
    print(
        f"Open http://127.0.0.1:{args.port}/ after startup. Ctrl+C stops the server.",
        flush=True,
    )
    os.execl(
        sys.executable,
        sys.executable,
        "-m",
        "logbridge",
        "serve",
        "--db",
        str(db),
        "--port",
        str(args.port),
    )


if __name__ == "__main__":
    main()
