"""Synthetic observations and CLI checks for read-only structural analysis."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from logbridge.cli import main
from logbridge.fingerprint import structural_fingerprint
from logbridge.unknown_analysis import analyze_group, analyze_samples
from logbridge.unknown_storage import MAX_SAMPLES_PER_GROUP, inspect_unknown

SAMPLES = Path(__file__).resolve().parents[1] / "datasets" / "samples"


def test_key_value_evidence_counts_bodies_once_and_preserves_key_order() -> None:
    a = 'SYN-GATE peer=192.0.2.5 bytes=8 mode=DENY path=/a?q=b note="one, two"'
    b = 'SYN-GATE peer=2001:db8::4 bytes=12 mode=DENY path=/b?q=c note="test|value"'
    records = [a, b, a, b + "\r\n", a + "\n"]
    report = analyze_samples(records)
    assert report == analyze_samples(records[::-1])
    assert report["status"] == "inferred"
    assert report["layout"] == "key_value"
    assert (report["delimiter"], report["assignment"]) == (" ", "=")
    assert report["delimiter_support"] == {" ": 2}
    assert report["layout_support"] == report["distinct_samples"] == 2
    assert report["retained_samples"] == 5 and report["duplicate_samples"] == 3
    fields = report["fields"]
    assert [f.get("key") for f in fields] == [
        None,
        "peer",
        "bytes",
        "mode",
        "path",
        "note",
    ]
    assert [f["position"] for f in fields] == list(range(6))
    assert all(f["support"] == 2 for f in fields)
    assert fields[0]["stable_literal"] == "SYN-GATE"
    assert fields[1]["types"] == {"ipv4": 1, "ipv6": 1}
    assert fields[2]["types"] == {"integer": 2}
    assert fields[3]["stable"] and fields[3]["stable_literal"] == "DENY"
    assert fields[4]["distinct_values"] == 2 and not fields[4]["stable"]
    assert fields[5]["types"] == {"quoted_text": 2}
    assert report["key_support"]["peer"] == 2
    assert report["warnings"] == []
    for private in ("192.0.2.5", "one, two", "/b?q=c", "source_ip", "destination_ip"):
        assert private not in json.dumps(report)


@pytest.mark.parametrize("delimiter", ["|", ",", ";", "\t"])
def test_delimited_fields_include_empty_positions_and_unbroken_timestamps(
    delimiter: str,
) -> None:
    a = delimiter.join(["LAB", "Dec  5 10:35:00", "", "192.0.2.10", "-1", "443", ""])
    b = delimiter.join(
        ["LAB", "2026-01-01 12:34:56Z", "", "2001:db8::1", "2.5", "443", ""]
    )
    assert structural_fingerprint(a) == structural_fingerprint(b)
    report = analyze_samples([a, b, a])
    assert report["layout"] == "delimited" and report["delimiter"] == delimiter
    assert report["delimiter_support"] == {delimiter: 2}
    assert report["key_support"] == {}
    fields = report["fields"]
    assert [f["position"] for f in fields] == list(range(7))
    assert fields[0]["stable_literal"] == "LAB"
    assert fields[1]["types"] == {"timestamp": 2}
    assert fields[2]["types"] == fields[6]["types"] == {"empty": 2}
    assert fields[3]["types"] == {"ipv4": 1, "ipv6": 1}
    assert fields[4]["types"] == {"integer": 1, "number": 1}
    assert fields[5]["stable_literal"] == "443" and "port" not in fields[5]


@pytest.mark.parametrize("copies", [0, 1, 5, MAX_SAMPLES_PER_GROUP])
def test_no_stability_claim_from_repeated_identical_body(copies: int) -> None:
    report = analyze_samples(["SYNTH|private|42\n"] * copies)
    assert report["distinct_samples"] == min(1, copies)
    assert report["status"] == "insufficient_evidence"
    assert report["warnings"] and report["layout"] is None
    assert report["layout_support"] == 0
    assert all("stable" not in field for field in report["fields"])
    assert "private" not in json.dumps(report)


@pytest.mark.parametrize(
    "records",
    [
        ["a=1 b=2", "a=2 b=4", "a=3 c=5"],
        ["a=1 b=2", "b=2 a=1"],
        ["LAB|1|2", "LAB,2,4"],
        ["LAB|A|1", "LAB|B"],
        ["LAB|a=1", "LAB|2"],
    ],
)
def test_conflicting_layouts_never_pick_the_majority(records: list[str]) -> None:
    report = analyze_samples(records)
    assert report["status"] == "conflicting_layouts"
    assert report["layout"] is None and report["fields"] == []
    assert report["warnings"][0] == "No unambiguous layout."
    assert report == analyze_samples(records[::-1])


@pytest.mark.parametrize(
    "records",
    [
        ["LAB|a,b", "TEST|b,c"],
        ["one two three", "four five six"],
        ["alpha", "beta"],
        ["a=1 a=2", "a=3 a=4"],
        ["a=1|bare|b=2", "a=2|other|b=3"],
        ['label="unfinished a', 'label="unfinished b'],
        ['label="a"extra', 'label="b"extra'],
    ],
)
def test_one_v1_group_can_still_be_ambiguous(records: list[str]) -> None:
    assert len({structural_fingerprint(r) for r in records}) == 1
    report = analyze_samples(records)
    assert report["status"] == "ambiguous_layout"
    assert report["layout"] is None and report["fields"] == []
    assert "No unambiguous layout." in report["warnings"]
    if records[0] == "a=1 a=2":
        assert report["key_support"] == {"a": 2}


def test_bounds_on_observations_positions_and_literals() -> None:
    with pytest.raises(ValueError, match="retention limit"):
        analyze_samples(["x=1"] * (MAX_SAMPLES_PER_GROUP + 1))
    with pytest.raises(ValueError, match="byte limit"):
        analyze_samples(["é" * 32769])
    beyond = analyze_samples(["a" + "|" * 64, "b" + "|" * 64])
    assert beyond["layout"] is None and "64 positions" in str(beyond["warnings"])
    prefix = "a" * 65534
    report = analyze_samples([prefix + "|1", prefix + "|2"])
    assert report["fields"][0]["literal_omitted"] is True
    assert prefix not in json.dumps(report)


def test_cli_uses_only_retained_samples_and_preserves_entire_database(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "samples #1.db"
    source = tmp_path / "synthetic.txt"
    a, b, other, _ = (SAMPLES / "unknown.txt").read_text().splitlines()
    known = (SAMPLES / "ufw.log").read_text().splitlines()[0]
    source.write_text("\n".join([known, a.replace("SYN-OBS", "OLD"), a, b, a, other]))
    assert (
        main(
            [
                "parse",
                str(source),
                "--parser",
                "auto",
                "--db",
                str(db),
                "--retain-unknown",
                "--unknown-samples-per-group",
                "3",
            ]
        )
        == 1
    )
    capsys.readouterr()
    group_id = "v1-70ce7a9b0ea573703a74958ab519b72c2840c68842f437c050acc53ab054d78c"
    snapshot = db.read_bytes()
    arguments = ["unknown", "analyze", group_id, "--db", str(db)]
    assert main(arguments + ["--json"]) == 0
    output = capsys.readouterr()
    assert not output.err and len(output.out.splitlines()) == 1
    page = json.loads(output.out)
    assert page["group_id"] == group_id and page["fingerprint_version"] == 1
    assert page["occurrences"] == 4 and page["retained_samples"] == 3
    assert page["distinct_samples"] == 2 and page["layout_support"] == 2
    assert page["fields"][0]["stable_literal"] == "SYN-OBS"
    assert page["fields"][2]["types"] == {"ipv4": 1, "ipv6": 1}
    assert main(arguments) == 0
    pretty = capsys.readouterr().out
    assert json.loads(pretty) == page
    for private in (
        "raw_record",
        "sample_id",
        "synthetic.txt",
        "192.0.2.14",
        "synthetic beta",
    ):
        assert private not in pretty and private not in output.out
    assert analyze_group(db, group_id) == page
    assert db.read_bytes() == snapshot


def test_conflicting_stored_rows_are_handled_without_modifying_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "mixed.db"
    source = SAMPLES / "unknown.txt"
    assert (
        main(
            [
                "parse",
                str(source),
                "--db",
                str(db),
                "--parser",
                "auto",
                "--retain-unknown",
            ]
        )
        == 1
    )
    capsys.readouterr()
    groups = inspect_unknown(db)["groups"]
    # Simulate an inconsistent group without changing the retained bytes or digests.
    target = next(g["group_id"] for g in groups if g["occurrences"] == 2)
    with closing(sqlite3.connect(db)) as connection, connection:
        connection.execute("UPDATE unknown_samples SET group_id = ?", (target,))
    before = db.read_bytes()
    assert main(["unknown", "analyze", target, "--db", str(db), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "conflicting_layouts" and report["layout"] is None
    assert report["delimiter_support"] == {" ": 3, "|": 1}
    assert report["key_support"]["peer"] == 2
    assert db.read_bytes() == before


def test_missing_database_and_legacy_database(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "legacy.db"
    args = ["unknown", "analyze", "missing", "--db", str(db), "--json"]
    assert main(args) == 1 and not db.exists()
    result = capsys.readouterr()
    assert not result.out and "database does not exist" in result.err
    with closing(sqlite3.connect(db)) as connection:
        connection.execute(
            "CREATE TABLE events(event_id TEXT PRIMARY KEY, event_json TEXT)"
        )
    before = db.read_bytes()
    assert main(args) == 1
    result = capsys.readouterr()
    assert not result.out and "unknown group not found" in result.err
    assert db.read_bytes() == before
