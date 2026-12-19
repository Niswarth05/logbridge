"""Explicit acquisition only. Offline runs validate every byte against the manifest."""

import argparse
import json
import tempfile
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

MANIFEST = json.loads(Path(__file__).with_name("sources.json").read_text())


def verify(root: Path) -> None:
    """Reject incomplete, changed and unpinned data before producing any metrics."""
    for name, item in MANIFEST.items():
        file = root / name
        if (
            not file.is_file()
            or file.stat().st_size != item["size"]
            or sha256(file.read_bytes()).hexdigest() != item["sha256"]
        ):
            raise ValueError(f"Missing or changed {name}. Check the dataset manifest.")


def acquire(root: Path) -> None:
    """Download bounded public files with private permissions, never replacing local data."""
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, item in MANIFEST.items():
        path = root / name
        if path.exists():
            continue
        with urlopen(item["url"], timeout=60) as source:
            data = source.read(item["size"] + 1)
        if sha256(data).hexdigest() != item["sha256"]:
            raise ValueError(f"Unexpected SHA-256 for {name}")
        with tempfile.NamedTemporaryFile(dir=root) as out:
            out.write(data)
            out.flush()
            path.hardlink_to(out.name)
        print("Verified", name)
    verify(root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    acquire(parser.parse_args().directory)
