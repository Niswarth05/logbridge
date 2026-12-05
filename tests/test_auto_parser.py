"""CLI behavior for automatic per-record parser selection."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from logbridge import cli
from logbridge.parsers.ufw import UfwParser

SAMPLES = Path(__file__).resolve().parents[1] / "datasets" / "samples"
MIXED = SAMPLES / "mixed.log"


def _parse(path: Path, parser: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "logbridge", "parse", str(path), "--parser", parser],
        capture_output=True,
        text=True,
        check=False,
    )


def test_auto_parses_mixed_fixture_in_input_order() -> None:
    lines = MIXED.read_bytes().decode("utf-8").splitlines(keepends=True)
    assert len(lines) == 5

    result = _parse(MIXED, "auto")

    assert result.returncode == 1
    assert result.stderr.splitlines() == [f"logbridge: {MIXED}:2: unrecognized format"]
    events = [json.loads(line) for line in result.stdout.splitlines()]
    assert [event["parser_id"] for event in events] == ["ufw", "ssh", "nginx", "ufw"]
    assert [event["raw_log"] for event in events] == [lines[0], *lines[2:]]
    assert [event["event_type"] for event in events] == [
        "firewall",
        "login",
        "http_activity",
        "firewall",
    ]
    assert "[UFW BLOCK]" in events[2]["user_agent"]


def test_auto_all_valid_mixed_file_with_misleading_filename(tmp_path: Path) -> None:
    lines = MIXED.read_bytes().splitlines()
    records = [lines[3] + b"\r\n", lines[4] + b"\n", lines[2] + b"\n", lines[0]]
    path = tmp_path / "ufw.log"
    path.write_bytes(b"".join(records))

    result = _parse(path, "auto")

    assert result.returncode == 0
    assert result.stderr == ""
    events = [json.loads(line) for line in result.stdout.splitlines()]
    assert [event["parser_id"] for event in events] == ["nginx", "ufw", "ssh", "ufw"]
    assert [
        event["raw_log"].encode() for event in events
    ] == path.read_bytes().splitlines(keepends=True)


def _stable_events(stdout: str) -> list[dict[str, object]]:
    events = [json.loads(line) for line in stdout.splitlines()]
    for event in events:
        del event["event_id"], event["processed_at"]
    return events


@pytest.mark.parametrize("parser", ["ufw", "ssh", "nginx"])
def test_auto_matches_explicit_parser_output(parser: str) -> None:
    path = SAMPLES / f"{parser}.log"
    auto = _parse(path, "auto")
    explicit = _parse(path, parser)

    assert auto.returncode == explicit.returncode == 0
    assert auto.stderr == explicit.stderr == ""
    expected = _stable_events(explicit.stdout)
    assert len(expected) == len(path.read_bytes().splitlines())
    assert _stable_events(auto.stdout) == expected


@pytest.mark.parametrize("reverse_registry", [False, True])
def test_auto_reports_ambiguous_match_without_parsing(
    reverse_registry: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class Alpha:
        parser_id = "alpha"

        def detect(self, raw_log: str) -> bool:
            return raw_log == "synthetic overlap\r\n"

        def parse(self, raw_log: str) -> None:
            pytest.fail("An ambiguous record must never reach a parser")

    class Zeta(Alpha):
        parser_id = "zeta"

    registry = [("alpha", Alpha), ("zeta", Zeta)]
    if reverse_registry:
        registry.reverse()
    monkeypatch.setattr(cli, "_PARSERS", dict(registry))
    path = tmp_path / "ambiguous.log"
    path.write_bytes(b"synthetic overlap\r\n")

    assert cli.main(["parse", str(path), "--parser", "auto"]) == 1
    result = capsys.readouterr()
    assert result.out == ""
    assert result.err.splitlines() == [
        f"logbridge: {path}:1: ambiguous format: alpha, zeta"
    ]


def test_auto_preserves_the_selected_parsers_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class Unrelated:
        parser_id = "unrelated"

        def detect(self, raw_log: str) -> bool:
            return False

        def parse(self, raw_log: str) -> None:
            pytest.fail("The CLI must not try an unrelated parser after failure")

    monkeypatch.setattr(cli, "_PARSERS", {"ufw": UfwParser, "unrelated": Unrelated})
    path = tmp_path / "malformed-ufw.log"
    good = "[UFW ALLOW] SRC=192.0.2.10\n"
    path.write_text(f"synthetic-fw kernel: [UFW BLOCK] truncated packet\n{good}")

    assert cli.main(["parse", str(path), "--parser", "auto"]) == 1
    result = capsys.readouterr()
    assert json.loads(result.out)["raw_log"] == good
    assert result.err.splitlines() == [
        f"logbridge: {path}:1: UFW record has no packet key-value fields."
    ]
