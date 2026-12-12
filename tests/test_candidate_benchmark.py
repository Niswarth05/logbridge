"""Score independently labeled synthetic Stage 4A decisions."""

import json
from collections import Counter
from pathlib import Path

from logbridge.candidate_mapping import suggest_mappings
from logbridge.unknown_analysis import analyze_samples

_FIXTURE = (
    Path(__file__).resolve().parents[1] / "datasets/samples/candidate-mapping.json"
)
_DATA = json.loads(_FIXTURE.read_text(encoding="utf-8"))


def test_labeled_decisions() -> None:
    scores = Counter(correct=0, wrong=0, abstained_correctly=0, missed=0)
    mismatches = []
    assert set(_DATA["cases"]) == set("ABCDEF")
    for case, fixture in _DATA["cases"].items():
        report = suggest_mappings(analyze_samples(fixture["records"]))
        expected = fixture["expected"]
        outputs = report["suggested"] + report["unresolved"]
        assert sorted(row["position"] for row in outputs) == list(range(len(expected)))
        for row in outputs:
            position = row["position"]
            label = expected[position]
            assert row.get("key") == label.get("key")
            assert row["rationale"] and row["support"] == (1 if case == "F" else 2)
            if "target" in row:
                scores[
                    "correct" if row["target"] == label.get("target") else "wrong"
                ] += 1
            elif "target" in label:
                scores["missed"] += 1
            elif row["reason"] == label["reason"]:
                scores["abstained_correctly"] += 1
            if any(row.get(k) != v for k, v in label.items()):
                mismatches.append((case, position, label, row))
    print("Measured field decisions", dict(scores))
    assert not mismatches
    assert dict(scores) == {
        "correct": 3,
        "wrong": 0,
        "abstained_correctly": 8,
        "missed": 0,
    }


def test_unaligned_reports_have_no_invented_fields() -> None:
    for status, records in _DATA["structural_rejections"].items():
        analysis = analyze_samples(records)
        assert analysis["status"] == status
        report = suggest_mappings(analysis)
        assert report["analysis_status"] == status
        assert report["suggested"] == report["unresolved"] == []
        assert report["warnings"] == [status]
        print(status, "suggestions", len(report["suggested"]))
