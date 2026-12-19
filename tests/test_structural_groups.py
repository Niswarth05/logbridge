"""Synthetic structural evidence, historical identity and bounded retention."""

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest

from logbridge.cli import main
from logbridge.fingerprint import structural_fingerprint
from logbridge.structural_groups import describe, relate, summarize
from logbridge.unknown_queries import variant_report
from logbridge.unknown_storage import RetentionPolicy, UnknownStore, inspect_unknown

FIXTURE = Path(__file__).parents[1] / "datasets/samples/structural-variants.txt"
START = datetime(2020, 1, 1, tzinfo=UTC)


def group(raw):
    return "v1-" + structural_fingerprint(raw)


def report(*lines):
    pairs = [(group(r), r) for r in lines]
    result = summarize(pairs, pairs[0][0])
    assert result == summarize(reversed(pairs), pairs[0][0])
    return result


def test_optional_keys_and_type_variation():
    lines = FIXTURE.read_text().splitlines()
    result = report(*lines)
    assert (result["distinct"], result["duplicates"], result["variants"]) == (2, 1, 2)
    (family,) = result["families"]
    assert family["unstable_order"] and family["distinct"] == 4
    fields = {f["field"]: f for f in family["fields"]}
    assert fields["note"] == dict(
        field="note",
        present=2,
        missing=2,
        empty=1,
        presence_ratio=0.5,
        status="optional",
        types={"empty": 1, "text": 1},
    )
    assert fields["src"]["types"] == {"ipv4": 3, "ipv6": 1}
    assert fields["bytes"]["types"] == {"integer": 3, "number": 1}
    assert fields["dst"]["status"] == "always_present"
    for sensitive in ("LAB-FW", "synthetic", "192.0.", "source_ip"):
        assert sensitive not in json.dumps(result)


@pytest.mark.parametrize("sep", [",", "\t", "|"])
def test_tagged_columns(sep):
    rows = [
        sep.join(["LAB", "192.0.2.1", "1"]),
        sep.join(["LAB", "2001:db8::a", "2.2", ""]),
        sep.join(["LAB", "192.0.2.1", "3", f'"x{sep}y"', '"a""b"']),
    ]
    (family,) = report(*rows)["families"]
    assert family["distinct"] == 3 and family["delimiter"] == sep
    assert [
        (f["present"], f["empty"], f["missing"]) for f in family["fields"][-2:]
    ] == [(2, 1, 1), (1, 0, 2)]


def test_incompatible_types_do_not_bridge_via_empty():
    rows = ["LAB x=1 y=2", "LAB x= y=3", "LAB x=oops y=4"]
    for index, r in enumerate(rows):
        (family,) = report(r, *rows[:index], *rows[index + 1 :])["families"]
        assert family["conflicting_fields"] == ["x"] and family["distinct"] == 1


def test_reorder_unlabelled_keys_and_nontransitive_matches():
    assert report("a=1 b=2 c=3", "c=4 a=2 b=5 z=3")["families"][0]["distinct"] == 2
    shapes = [
        describe(line) for line in ("LAB a=1 b=2", "LAB a=1 b=2 c=3", "LAB b=2 c=3")
    ]
    result = relate(shapes)
    assert result.ambiguous == set(shapes)
    assert all(result.families[s] == s for s in shapes)


@pytest.mark.parametrize(
    "one,two",
    [
        ("AUTH,1,2", "FLOW,1,2"),
        ("AUTH a=1 b=2", "FLOW a=1 b=2"),
        ("x=1 y=2", "y=2 x=1"),
        ("192.0.2.1,1,2", "2001:db8::1,2,3,4"),
        (
            "Jan  1 12:00:00 host mail[777]: Notice 1",
            "Jan  1 12:00:00 host ssh[222]: Notice 2",
        ),
        ("LAB,1,2", "LAB,1,2,3,4,5"),
    ],
)
def test_weak_similarity_is_not_equivalence(one, two):
    assert len(set(relate(map(describe, [one, two])).families.values())) == 2


@pytest.mark.parametrize("raw", ["LAB a=1 a=2", "LAB,1|2,3", 'LAB,"broken,3'])
def test_ambiguous_fields_abstain(raw):
    (family,) = report(raw)["families"]
    assert family["kind"] == "ambiguous" and not family["fields"]


def add(store, rows):
    for i, raw in enumerate(rows, 1):
        store.retain(
            raw.encode(),
            received_at=START + timedelta(seconds=i),
            source_type="file",
            line_number=i,
        )


@pytest.mark.parametrize(
    ("strategy", "distinct"), [("latest", 1), ("representative", 3)]
)
def test_identical_budgets_and_immutable_evidence(tmp_path, strategy, distinct):
    db = tmp_path / "samples.db"
    rows = ["LAB ip=192.0.2.1", "LAB ip=2001:db8::1", "LAB ip=192.0.2.3"] + [
        "LAB ip=192.0.2.4"
    ] * 10
    with closing(sqlite3.connect(db)) as conn:
        add(
            UnknownStore(conn, RetentionPolicy(samples_per_group=3, strategy=strategy)),
            rows,
        )
    gid = group(rows[0])
    info = inspect_unknown(db, gid)
    assert info["group"]["occurrences"] == 13
    assert len(info["samples"]) == 3
    for sample in info["samples"]:
        assert (
            sample["sha256"]
            == sha256(rows[sample["line_number"] - 1].encode()).hexdigest()
        )
    result = variant_report(db, gid)
    assert result["evictions"] == 10 and result["distinct"] == distinct
    if strategy == "representative":
        assert {s["line_number"] for s in info["samples"]} == {1, 2, 13}


def test_shrink_and_rollback(tmp_path):
    db = tmp_path / "small.db"
    with closing(sqlite3.connect(db)) as conn:
        add(
            UnknownStore(conn, RetentionPolicy()),
            [f"{key}={i}" for key in "ab" for i in range(5)],
        )
        small = UnknownStore(
            conn, RetentionPolicy(samples_per_group=1, strategy="representative")
        )
        before = inspect_unknown(db)
        conn.execute(
            "CREATE TRIGGER deny BEFORE DELETE ON unknown_samples BEGIN SELECT RAISE(ABORT,'test'); END"
        )
        with pytest.raises(sqlite3.IntegrityError):
            add(small, ["b=22"])
        assert inspect_unknown(db) == before
        conn.execute("DROP TRIGGER deny")
        add(small, ["b=23"])
        assert inspect_unknown(db)["retention"]["retained_samples"] == 2


def test_fail_closed_comparison_limit(tmp_path):
    db = tmp_path / "bound.db"
    with closing(sqlite3.connect(db)) as conn:
        add(
            UnknownStore(conn, RetentionPolicy(max_groups=256)),
            [f"TAG{i} a=1 b=2 k{i // 2}=3" for i in range(258)],
        )
    result = variant_report(db, group("TAG0 a=1 b=2 k0=3"))
    assert result["local_only"] and len(result["families"]) == 2


def test_variants_cli_read_only(tmp_path, capsys):
    db = tmp_path / "cli.db"
    args = [
        "parse",
        str(FIXTURE),
        "--db",
        str(db),
        "--parser",
        "auto",
        "--unknown-retention",
        "representative",
    ]
    with pytest.raises(SystemExit):
        main(args)
    assert main([*args, "--retain-unknown"]) == 1
    capsys.readouterr()
    gid = group(FIXTURE.read_text().splitlines()[0])
    before = db.read_bytes()
    assert (
        main(["unknown", "analyze", gid, "--db", str(db), "--variants", "--json"]) == 0
    )
    assert json.loads(capsys.readouterr().out)["families"][0]["distinct"] == 4
    assert db.read_bytes() == before
