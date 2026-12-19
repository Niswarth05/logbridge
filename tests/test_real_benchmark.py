"""Synthetic checks for the evaluation protocol. No downloads or external records."""

from dataclasses import replace

import pytest
from benchmarks.real.acquire import verify
from benchmarks.real.corpus import FIREWALL, FLOW, Record, apache, named, split
from benchmarks.real.metrics import decisions, evaluate, grouping, matches_field, scores
from benchmarks.real.workflow import reference, train


def test_manifest_required_without_network(tmp_path):
    with pytest.raises(ValueError, match="Missing or changed"):
        verify(tmp_path)
    assert not list(tmp_path.iterdir())


def test_pairs_include_false_merges_and_fragmentation():
    report = grouping([("x", "a"), ("x", "a"), ("x", "b"), ("y", "a")])
    assert report["fragmented"] == report["merged"] == 1
    assert report["mixed_records"] == 3
    assert report["precision"] == report["recall"] == 0.333333
    singleton = grouping([("one", "alone")])
    assert singleton["precision"] is None and singleton["recall"] is None


def test_abstentions_and_incorrect_roles_cannot_inflate_metrics():
    truth = {0: "source_ip", 1: "destination_ip", 2: None}
    result = decisions(truth, {0: "destination_ip", 1: "destination_ip"})
    assert result == dict(correct=1, wrong=1, missed=1, abstained=1)
    result["positions"] = 3
    assert scores(result)["precision"] == scores(result)["recall"] == 0.5
    empty = decisions(truth, {})
    empty["positions"] = 3
    assert scores(empty)["precision"] is None
    assert scores(empty)["recall"] == scores(empty)["coverage"] == 0


def test_absence_is_allowed_only_for_optional_fields():
    assert matches_field({}, "invalid_user", None)
    assert not matches_field({}, "invalid_user", True)
    assert not matches_field({}, "source_ip", None)
    assert not matches_field({"source_port": True}, "source_port", 1)
    row = Record(
        "sshd: Failed password for example from 192.0.2.10 port 1234 ssh2",
        "attempt",
        "one",
        "ssh",
        {"invalid_user": None, "username": "example"},
    )
    score = evaluate([row])
    assert score["strict_key_exact"] == 0 and score["exact"] == 1
    assert evaluate([replace(row, fields={"username": "other"})])["exact"] == 0
    assert evaluate([replace(row, expected=None)])["wrong_selection"] == 1


def test_split_blocks_copies_and_related_observations():
    rows = [Record(f"{n},443,1,443,allow\n", "ports", "443") for n in range(3)]
    rows += [Record(f"1,{n},1,{n},allow\n", "ports", str(n)) for n in range(20)]
    discovery, held, quarantined = split(FIREWALL, rows + rows)
    assert discovery and quarantined
    assert not ({r.cluster for r in discovery} & {r.cluster for r in held})
    assert len(discovery) + len(held) + quarantined == 2 * len(rows)
    assert split(FIREWALL, rows + rows) == (discovery, held, quarantined)


@pytest.mark.parametrize("source", [FIREWALL, FLOW])
def test_native_and_named_workflows_do_not_share_samples(tmp_path, source):
    raw = [
        f"{port},443,0,0,allow,5,2,3,1,0,1,0\n"
        if source == FIREWALL
        else f"1000.0\tid{port}\t192.0.2.1\t{port}\t198.51.100.2\t443\ttcp\t-   benign\n"
        for port in range(5000, 5006)
    ]
    rows = [Record(line, "schema", "training") for line in raw]
    rows = [replace(row, fields=reference(source, row)) for row in rows]
    native, registry = train(tmp_path / "native.sqlite", source, rows, adapted=False)
    assert "blocked" in native and registry is None
    adapted, registry = train(tmp_path / "named.sqlite", source, rows, adapted=True)
    assert adapted["preserved"] and adapted["rollback"]
    assert adapted["versions"][1]["linked"] == 5
    parser = registry["study-" + source.lower()]()
    assert not parser.detect(raw[0])
    assert parser.detect(named(source, rows[0]))


def test_pseudonyms_are_evidence_without_ip_semantics():
    line = 'client-a - - [01/Jan/2026:04:30:00 +0430] "GET / HTTP/1.1" 200 20 "-" "Browser"\n'
    row = apache(line)
    assert row.fields["source_ip"] is None
    assert row.fields["unmapped_fields"] == {"source_ip": ["client-a"]}
    assert row.fields["normalized_timestamp"] == "2026-01-01T00:00:00+00:00"
    report = evaluate([row, apache(line[:-3])])
    assert report["recognized"] == report["exact"] == report["warnings"] == 1
    assert report["malformed"] == report["rejected"] == 1
