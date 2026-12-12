"""Independent synthetic Stage 4B decisions and aggregate evidence invariants."""

import json
from collections import Counter
from copy import deepcopy
from pathlib import Path

import pytest

from logbridge.candidate_mapping import suggest_mappings
from logbridge.unknown_analysis import analyze_samples

_SAMPLES = Path(__file__).resolve().parents[1] / "datasets/samples"
_EXPECTED_TARGETS = {
    "source_port",
    "destination_port",
    "network_protocol",
    "action",
    "outcome",
    "http_status",
    "original_timestamp",
}


def _metrics(scores: Counter) -> dict:
    def ratio(numerator, denominator):
        return numerator / denominator if denominator else None

    proposed = scores["correct"] + scores["wrong"]
    return {
        "correct": scores["correct"],
        "wrong": scores["wrong"],
        "correct_abstentions": scores["correct_abstentions"],
        "missed": scores["missed"],
        "precision": ratio(scores["correct"], proposed),
        "recall": ratio(scores["correct"], scores["positives"]),
        "coverage": ratio(proposed, scores["fields"]),
    }


def test_metrics_include_wrong_and_missed_decisions():
    assert all(
        _metrics(Counter())[key] is None for key in ("precision", "recall", "coverage")
    )
    for scores, expected in [
        (Counter(fields=3, positives=1, missed=1, correct_abstentions=2), (None, 0, 0)),
        (Counter(fields=3, positives=1, correct=1, wrong=2), (1 / 3, 1, 1)),
        (Counter(fields=2, positives=2, wrong=1, correct=1), (0.5, 0.5, 1)),
    ]:
        metrics = _metrics(scores)
        assert (
            metrics["precision"],
            metrics["recall"],
            metrics["coverage"],
        ) == expected


def test_advanced_benchmark():
    fixtures = json.loads(
        (_SAMPLES / "advanced-mapping.json").read_text(encoding="utf-8")
    )
    totals = Counter()
    mismatches = []
    measured = {}
    for category, cases in fixtures["cases"].items():
        scores = Counter()
        for number, (records, labels, *utc) in enumerate(cases, start=1):
            report = suggest_mappings(analyze_samples(records, mapping_evidence=True))
            rows = sorted(
                report["suggested"] + report["unresolved"], key=lambda r: r["position"]
            )
            assert [r["position"] for r in rows] == list(range(len(labels)))
            for row, expected in zip(rows, labels, strict=True):
                scores["fields"] += 1
                scores["positives"] += expected in _EXPECTED_TARGETS
                if "target" in row:
                    scores["correct" if row["target"] == expected else "wrong"] += 1
                    assert row["rationale"] and row["evidence"]
                    assert (
                        sum(row["types"].values())
                        == row["support"]
                        == report["distinct_samples"]
                    )
                elif expected in _EXPECTED_TARGETS:
                    scores["missed"] += 1
                elif row["reason"] == expected:
                    scores["correct_abstentions"] += 1
                if row.get("target", row.get("reason")) != expected:
                    mismatches.append((category, number, expected, row))
                if utc:
                    assert (
                        row.get("evidence", {}).get("normalized_timestamp_eligible")
                        is utc[0]
                    )
        measured[category] = _metrics(scores)
        totals.update(scores)
    measured["total"] = _metrics(totals)
    print(json.dumps(measured, indent=2))
    assert not mismatches
    assert totals["fields"] == 84 and totals["positives"] == 27
    assert totals["correct"] == 27 and totals["correct_abstentions"] == 57
    assert totals["wrong"] == totals["missed"] == 0


def _advanced(*records):
    return analyze_samples(records, mapping_evidence=True)


def test_extension_does_not_change_analyzer_contract():
    records = [
        "SPT=0 PROTO=udp secret=sensitive",
        "SPT=65535 PROTO=udp secret=sensitive",
    ]
    baseline = analyze_samples(records)
    assert "evidence_version" not in baseline
    assert baseline["fields"][1]["stable_literal"] == "udp"
    assert all("validation" not in field for field in baseline["fields"])
    extended = _advanced(*records)
    assert "sensitive" not in json.dumps(extended)
    assert extended.pop("evidence_version") == 1
    for old, new in zip(baseline["fields"], extended["fields"], strict=True):
        new.pop("validation")
        old.pop("stable_literal", None)
    assert baseline == extended
    assert suggest_mappings(analyze_samples(records))["mapping_version"] == 1


def test_conflict_resolution_preserves_unrelated_decisions_and_privacy():
    a = "SRC=192.0.2.9 DPT=53 PROTO=UDP DPORT=21 ACT=DENY ACTION=ALLOW password=private"
    b = "SRC=2001:db8::8 DPT=443 PROTO=TCP DPORT=22 ACT=BLOCK ACTION=ACCEPT password=private"
    evidence = _advanced(a, b, a + "\r\n", b + "\n")
    evidence["fields"][1]["validation"]["private"] = "secret"
    before = deepcopy(evidence)
    result = suggest_mappings(evidence)
    assert evidence == before
    assert result["mapping_version"] == 2 and result["duplicate_samples"] == 2
    assert [r["target"] for r in result["suggested"]] == [
        "source_ip",
        "network_protocol",
    ]
    assert [r["evidence"] for r in result["suggested"]] == [
        {"valid_ip": 2},
        {"recognized_protocol": 2},
    ]
    assert [r.get("contested_target") for r in result["unresolved"]] == [
        "destination_port"
    ] * 2 + ["action"] * 2 + [None]
    evidence["fields"].reverse()
    assert json.dumps(suggest_mappings(evidence)) == json.dumps(result)
    assert json.dumps(suggest_mappings(_advanced(b, a, a, b))) == json.dumps(result)
    for value in ("192.0.", "2001:", "private", "UDP", "ACCEPT", "secret", "443"):
        assert value not in json.dumps(result)


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        {},
        {"valid_port": 3},
        {"valid_port": True},
        {"valid_port": -1},
        {"valid_port": 2.0},
    ],
)
def test_corrupt_aggregates_abstain_locally(invalid):
    report = _advanced("SPT=1 DPT=53", "SPT=2 DPT=80")
    report["fields"][0]["validation"] = invalid
    result = suggest_mappings(report)
    assert result["unresolved"][0]["reason"] == "insufficient_evidence"
    assert [r["target"] for r in result["suggested"]] == ["destination_port"]


def test_partial_support_and_unknown_version_fail_closed():
    report = _advanced(
        "PROTO=TCP HTTP_STATUS=200 ACTION=ALLOW",
        "PROTO=icmp HTTP_STATUS=301 ACTION=DENY",
    )
    report["fields"][0]["support"] = 1
    report["key_support"]["HTTP_STATUS"] = 1
    result = suggest_mappings(report)
    assert [r["reason"] for r in result["unresolved"]] == ["insufficient_evidence"] * 2
    assert [r["target"] for r in result["suggested"]] == ["action"]
    for version in (None, True, 2):
        result = suggest_mappings({**report, "evidence_version": version})
        assert not result["suggested"] and result["warnings"] == [
            "insufficient_evidence"
        ]


@pytest.mark.parametrize(
    ("records", "reason"),
    [
        (
            ["ACTION=ALLOW ACTION=DENY", "ACTION=BLOCK ACTION=ACCEPT"],
            "ambiguous_layout",
        ),
        (["HTTP_STATUS=403", "AUTH_RESULT=SUCCESS"], "conflicting_layouts"),
        (["SPT=53\n", "SPT=53\r\n"], "insufficient_evidence"),
        (["53|TCP|403", "22|UDP|200"], "unlabeled_position"),
    ],
)
def test_ineligible_structures(records, reason):
    result = suggest_mappings(_advanced(*records))
    assert not result["suggested"] and result["warnings"] == [reason]


@pytest.mark.parametrize(
    ("a", "b", "metric", "count"),
    [
        ("2026-12-05T10:30:00Z", "2026-12-05T10:31:00Z", "explicit_utc", 2),
        (
            "2026-12-05T10:30:00-0000",
            "2026-12-05T10:30:00-00:00",
            "unknown_local_offset",
            2,
        ),
        ("2026-12-05 10:30:00", "2026-12-05T10:31:00Z", "without_timezone", 1),
        ("Dec  5 10:30:00", "Dec  6 10:30:00", "missing_year", 2),
        ("0001-01-01T00:00:00+12:00", "2026-02-29T10:30:00", "invalid_timestamp", 2),
        (
            "[29/Feb/2026:00:01:02 +0530]",
            "[31/Apr/2026:10:30:00 +0530]",
            "invalid_timestamp",
            2,
        ),
    ],
)
def test_time_buckets(a, b, metric, count):
    report = _advanced(f"EVENT_TIME={a}", f"EVENT_TIME={b}")
    result = suggest_mappings(report)
    rows = result["suggested"] + result["unresolved"]
    assert rows[0]["evidence"][metric] == count
    assert bool(result["suggested"]) == (
        metric not in {"missing_year", "invalid_timestamp"}
    )
    assert a not in json.dumps(result) and b not in json.dumps(result)
    report["fields"][0]["validation"][metric] = count - 1
    assert (
        suggest_mappings(report)["unresolved"][0]["reason"] == "insufficient_evidence"
    )


def test_all_observations_required_even_against_a_majority():
    analysis = _advanced(
        "PROTO=tcp ACTION=DENY", "PROTO=udp ACTION=BLOCK", "PROTO=bad ACTION=REJECT"
    )
    result = suggest_mappings(analysis)
    assert not result["suggested"]
    assert [r["evidence"] for r in result["unresolved"]] == [
        {"recognized_protocol": 2},
        {"recognized_action": 2},
    ]


def test_conflicting_and_generic_labels_do_not_gain_context_from_adjacent_fields():
    result = suggest_mappings(
        _advanced(
            "HTTP_AUTH_RESULT=FAILURE STATUS=403 HTTP_STATUS=403 AUTH_RESULT=FAILURE SPT_DPT=1",
            "HTTP_AUTH_RESULT=SUCCESS STATUS=200 HTTP_STATUS=200 AUTH_RESULT=SUCCESS SPT_DPT=2",
        )
    )
    assert [r["reason"] for r in result["unresolved"]] == [
        "conflicting_label",
        "ambiguous_role",
        "conflicting_label",
    ]
    assert [r["target"] for r in result["suggested"]] == ["http_status", "outcome"]


def test_unknown_month_prevents_layout_alignment():
    report = _advanced(
        "EVENT_TIME=[29/Feb/2026:00:01:02 +0530]",
        "EVENT_TIME=[05/Xyz/2026:10:30:00 +0530]",
    )
    result = suggest_mappings(report)
    assert not result["suggested"] and result["warnings"] == ["conflicting_layouts"]


def test_advanced_bounds_and_exact_matches():
    records = [
        " ".join([f"seq={i}", "ACTION=allow"] + [f"key{n}=1" for n in range(62)])
        for i in range(16)
    ]
    result = suggest_mappings(_advanced(*records))
    assert result["suggested"][0]["evidence"] == {"recognized_action": 16}
    assert len(result["unresolved"]) == 63
    assert not suggest_mappings(_advanced(*(s + " beyond=1" for s in records)))[
        "suggested"
    ]
    with pytest.raises(ValueError):
        _advanced(*records, records[0])
    labels = _advanced(
        "auth-result=SUCCESS Http.Code=200 SPORTING=32",
        "auth-result=FAILURE Http.Code=403 SPORTING=33",
    )
    assert all(
        r["reason"] == "unsupported_key" for r in suggest_mappings(labels)["unresolved"]
    )


def test_cli_discovery_walkthrough(tmp_path, capsys):
    from logbridge.cli import main

    db = tmp_path / "events.sqlite3"
    common = ["--db", str(db)]
    assert (
        main(
            [
                "parse",
                str(_SAMPLES / "advanced-discovery.txt"),
                "--retain-unknown",
                "--parser",
                "auto",
                *common,
            ]
        )
        == 1
    )
    parsed = capsys.readouterr()
    assert not parsed.out and parsed.err.count("unrecognized format") == 11
    before = db.read_bytes()
    assert main(["unknown", "list", *common]) == 0
    groups = json.loads(capsys.readouterr().out)["groups"]
    assert len(groups) == 4
    targets = set()
    for group in groups:
        args = [group["group_id"], *common]
        assert main(["unknown", "analyze", *args, "--json"]) == 0
        analysis = capsys.readouterr().out
        assert "validation" not in analysis and "evidence_version" not in analysis
        assert main(["unknown", "suggest", *args, "--json"]) == 0
        machine = capsys.readouterr().out
        assert main(["unknown", "suggest", *args, "--json"]) == 0
        assert machine == capsys.readouterr().out
        assert main(["unknown", "suggest", *args]) == 0
        human = capsys.readouterr().out
        for token in (
            "DENY",
            "FAILURE",
            "UDP",
            "192.0.2.",
            "198.51.100.",
            "51234",
            "2026-12-05",
            "403",
            "advanced-discovery.txt",
        ):
            assert token not in machine + human
        result = json.loads(machine)
        assert result["mapping_version"] == 2 and result["distinct_samples"] == 2
        assert result["duplicate_samples"] == group["occurrences"] - 2
        names = tuple(row["target"] for row in result["suggested"])
        targets.add(names)
        if not names:
            assert [r["reason"] for r in result["unresolved"]] == [
                "ambiguous_role",
                "ambiguous_role",
                "incompatible_type",
            ]
            assert "recognized_protocol=1" in human
        elif names[-1] == "original_timestamp":
            assert f"normalized_timestamp_eligible={'http_status' in names}" in human
        assert main(["unknown", "analyze", *args, "--json"]) == 0
        assert capsys.readouterr().out == analysis
    assert targets == {
        (),
        (
            "source_ip",
            "destination_ip",
            "source_port",
            "destination_port",
            "network_protocol",
            "action",
        ),
        ("source_ip", "http_status", "original_timestamp"),
        ("source_ip", "outcome", "original_timestamp"),
    }
    assert db.read_bytes() == before


@pytest.mark.parametrize("kind", ["protocol", "time"])
def test_stable_value_cannot_have_inconsistent_validation(kind):
    analysis = _advanced(
        "PROTO=tcp EVENT_TIME=2026-12-01T00:00:00Z DPT=22",
        "PROTO=tcp EVENT_TIME=2026-12-01T00:00:00Z DPT=80",
    )
    if kind == "protocol":
        analysis["fields"][0]["validation"]["recognized_protocol"] = 1
    else:
        analysis["fields"][1]["validation"].update(explicit_utc=1, without_timezone=1)
    result = suggest_mappings(analysis)
    assert [r["reason"] for r in result["unresolved"]] == ["insufficient_evidence"]
    assert len(result["suggested"]) == 2
