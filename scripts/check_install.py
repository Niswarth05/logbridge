"""Exercise an installed wheel from outside the source tree on Linux."""

import argparse
import json
import subprocess
import sys
import tomllib
from importlib.metadata import distribution
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    """Check CLI behavior, packaging and optional dependencies in a fresh venv."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", action="store_true")
    args = parser.parse_args()
    dist = distribution("logbridge")
    package = Path(dist.locate_file("logbridge")).resolve()
    assert package.is_relative_to(Path(sys.prefix).resolve())
    assert (
        not json.loads(dist.read_text("direct_url.json") or "{}")
        .get("dir_info", {})
        .get("editable")
    )
    assert (
        dist.version
        == tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    )
    for source in (ROOT / "src/logbridge").rglob("*"):
        if source.is_file() and "__pycache__" not in source.parts:
            installed = package / source.relative_to(ROOT / "src/logbridge")
            assert installed.read_bytes() == source.read_bytes(), source.name

    with TemporaryDirectory() as scratch:

        def run(*options: str | Path) -> str:
            return subprocess.check_output(
                [Path(sys.executable).with_name("logbridge"), *options],
                cwd=scratch,
                text=True,
                timeout=30,
            )

        assert run("--version").strip() == f"logbridge {dist.version}"
        assert "collect" in run("--help")
        db = Path(scratch) / "events.sqlite3"
        lines = run(
            "parse",
            ROOT / "datasets/samples/nginx.log",
            "--parser",
            "nginx",
            "--db",
            db,
        ).splitlines()
        assert len(lines) == 4
        assert (
            run("search", "--db", db, "--http-status", "403", "--count").strip() == "1"
        )
        for line in lines:
            event = json.loads(line)["event_id"]
            assert run("get", event, "--db", db) == line + "\n"
            assert "verified" in run("verify", event, "--db", db)
        if args.api:
            import uvicorn

            from logbridge.api import create_app

            assert uvicorn.__version__
            assert create_app(db).version == dist.version
        else:
            assert not any(
                find_spec(name) for name in ("fastapi", "uvicorn", "pydantic")
            )
    print(f"Installed {dist.version} passed with api={args.api}")


if __name__ == "__main__":
    main()
