"""Execute one case in an isolated, time-limited Linux subprocess."""

import json
import resource
import sys
from pathlib import Path

from .metrics import summary


def measure(root: Path, case: dict, config: dict) -> dict:
    if any(root.iterdir()):
        raise ValueError("worker requires an empty scratch directory")
    section, kind, n = case["section"], case["kind"], case["n"]
    seed = config["seed"]
    if section in ("parse", "registry"):
        from .parsing import parsing, registry

        trial = (parsing if section == "parse" else registry)(root, kind, n, seed)
    elif section in ("storage", "retention", "real"):
        from .writes import writer

        trial = writer(root, section, kind, n, seed, config)
    elif section == "queries":
        from .queries import queries

        trial = queries(root, n, seed, config["observations"])
    else:
        from .live import collector

        trial = collector(root, kind, n, seed, config["duration"])
    trial(True)
    runs = [trial(False) for _ in range(config["repetitions"])]
    return dict(runs=runs, summary=summary(runs))


if __name__ == "__main__":
    root, case, config = json.load(sys.stdin)
    for limit, key in [
        (resource.RLIMIT_AS, "memory_mib"),
        (resource.RLIMIT_FSIZE, "file_mib"),
    ]:
        cap = config[key] * 1024**2
        resource.setrlimit(limit, (cap, cap))
    print(json.dumps(measure(Path(root), case, config), allow_nan=False))
