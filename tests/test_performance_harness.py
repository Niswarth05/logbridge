"""Correctness contracts only. No throughput thresholds or external data."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from subprocess import TimeoutExpired

import pytest
from benchmarks.performance import __main__ as runner
from benchmarks.performance.live import run_stream
from benchmarks.performance.metrics import files, percentiles, summary
from benchmarks.performance.parsing import KINDS, parsing, registry
from benchmarks.performance.queries import queries
from benchmarks.performance.records import sample
from benchmarks.performance.worker import measure
from benchmarks.performance.writes import ingest, retention, verify_rows

from logbridge.parsers.registry import PARSERS


def test_reductions_and_nearest_ranks():
    assert summary([{"n": 4}, {"n": 1}, {"n": 3}]) == {
        "n": {"min": 1, "median": 3, "max": 4}
    }
    assert percentiles([x * 1000000 for x in range(100, 0, -1)]) == {
        "observations": 100,
        "p50_ms": 50,
        "p95_ms": 95,
        "p99_ms": 99,
    }
    assert percentiles([]) == {"observations": 0}
    with pytest.raises(AssertionError):
        summary([{"a": 1}, {"b": 1}])


@pytest.mark.parametrize(
    "args",
    [
        "--rates 500 100",
        "--rates 1001",
        "--counts 1000001",
        "--db-counts 0",
        "--repetitions 2",
        "--observations 99",
        "--duration 31",
        "--timeout 0",
        "--file-mib 1",
        "--sections live live",
    ],
)
def test_unbounded_or_invalid_requests(args):
    with pytest.raises(SystemExit):
        runner.arguments(args.split())


def test_budget_and_scale_selection(tmp_path, monkeypatch):
    config = runner.arguments(["--file-mib", "8", "--memory-mib", "128"])
    schedule = list(runner.cases(config))
    assert ("parse", "mixed", 1000000) in schedule
    assert ("registry", "custom-50", 10000) in schedule
    assert ("live", "udp", 1000) in schedule
    monkeypatch.setattr(runner, "available_mib", lambda: 1024)

    class Space:
        free = 10**10

    monkeypatch.setattr(runner.shutil, "disk_usage", lambda path: Space)

    def guard(section, n):
        return runner.guard(tmp_path, config, dict(section=section, n=n))

    assert "database" in guard("storage", 100000)
    assert "memory" in guard("parse", 1000000)
    assert guard("live", 100) is None
    Space.free = 0
    assert guard("parse", 5) == "disk reserve"
    monkeypatch.setattr(runner, "available_mib", lambda: 100)
    assert "memory" in guard("parse", 5)


def test_timeout_cleanup_and_do_not_replace_existing_output(tmp_path, monkeypatch):
    dest = tmp_path / "new"
    config = runner.arguments(
        ["--sections", "live", "--rates", "10", "100", "--output", str(dest)]
    )
    monkeypatch.setattr(runner, "environment", lambda root: {})
    monkeypatch.setattr(runner, "guard", lambda *args: None)

    def timeout(cmd, **kwargs):
        folder, _, _ = json.loads(kwargs["input"])
        (Path(folder) / "partial.db").touch()
        raise TimeoutExpired(cmd, 1)

    monkeypatch.setattr(runner.subprocess, "run", timeout)
    assert runner.run(config) == 0
    report = dest / "results.json"
    assert list(dest.iterdir()) == [report]
    reasons = [row["skipped"] for row in json.loads(report.read_text())["cases"]]
    assert reasons == ["case time limit", "previous rate saturated or incomplete"] * 2
    with pytest.raises(FileExistsError):
        runner.run(config)


def test_deterministic_sequences_and_no_payload_in_summary(tmp_path):
    stream = [sample("mixed", i, 73) for i in range(30)]
    assert stream == [sample("mixed", i, 73) for i in range(30)]
    assert stream != [sample("mixed", i, 74) for i in range(30)]
    assert len(dict(stream)) == 30
    result = measure(
        tmp_path, dict(section="parse", kind="mixed", n=30), runner.arguments([])
    )
    assert len(result["runs"]) == 3
    assert result["summary"]["count"]["min"] == 30
    assert "192.0." not in json.dumps(result)
    (tmp_path / "existing").touch()
    with pytest.raises(ValueError, match="empty"):
        measure(tmp_path, {}, {})


@pytest.mark.parametrize("kind", KINDS)
def test_parser_stimuli(tmp_path, kind):
    assert parsing(tmp_path, kind, 6, 73)(False)["count"] == 6


@pytest.mark.parametrize("kind", ["hit-0", "miss-5", "custom-50"])
def test_registry_stimuli(tmp_path, kind):
    assert registry(tmp_path, kind, 3, 44)(False)["count"] == 3


@pytest.mark.parametrize("kind", ["active", "file", "transport"])
def test_production_writes(tmp_path, kind):
    path = tmp_path / "data.db"
    metrics = ingest(path, kind, 6, 11)
    assert metrics["committed"] == metrics["commit_observations"] == 6
    assert files(path)["database_bytes"] == metrics["database_bytes"]


def test_proof_detects_damage_missing_sequences_and_wrong_versions(tmp_path):
    path = tmp_path / "data.db"
    ingest(path, "file", 1, 73)
    raw, role = sample("mixed", 0, 73)
    expected = {raw: (role, PARSERS[role].version)}
    with closing(sqlite3.connect(path)) as db:
        verify_rows(db, expected)
        with pytest.raises(AssertionError, match="missing"):
            verify_rows(db, {**expected, "extra": ("ufw", "0")})
        with pytest.raises(AssertionError, match="unexpected"):
            verify_rows(db, {})
        with pytest.raises(AssertionError, match="identity"):
            verify_rows(db, {raw: (role, "0")})
        db.execute("UPDATE events SET sha256='invalid'")
        with pytest.raises(AssertionError, match="digest"):
            verify_rows(db, expected)


@pytest.mark.parametrize("policy", ["latest", "representative", "disabled"])
def test_retention_accounting(tmp_path, policy):
    result = retention(tmp_path / "retention.db", policy, 30, 73)
    assert result["kept"] + result["evicted"] == (0 if policy == "disabled" else 30)
    assert result["profiles"] <= result["distinct"] <= result["kept"] <= 5


@pytest.mark.parametrize("transport", ["tcp", "udp"])
def test_send_and_persistence_accounting(tmp_path, transport):
    result = run_stream(tmp_path / "live.db", transport, 100, 10, 73)
    assert result["sent"] == result["received"] == 10
    assert (
        result["accepted"]
        == result["committed"]
        == result["delivery_observations"]
        == 9
    )
    assert result["rejected"] == 1 and result["dropped"] == result["unobserved"] == 0


def test_api_and_direct_query_contract(tmp_path):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    result = queries(tmp_path, 100, 73, 1)(False)
    assert result["count"] == 26
    assert len([k for k in result if k.endswith("_observations")]) == 26
