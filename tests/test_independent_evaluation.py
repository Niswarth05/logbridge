"""Synthetic controls for the optional, offline real-corpus scorer."""

import pytest
from benchmarks.real.independent import FIREWALL, _freeze, score


@pytest.mark.parametrize(
    ("ports", "expected", "status"),
    [
        ("1234,443", {"source_port": 1234, "destination_port": 443}, "failed"),
        (
            "443,443",
            {"source_port": 443, "destination_port": 443},
            "partially_assessed",
        ),
        ("443,443", {"source_port": 443}, "partially_assessed"),
        ("1234,443", {}, "unassessed"),
    ],
)
def test_swapped_columns_need_discriminating_labels(ports, expected, status):
    row = ports + ",60000,443,allow,1,2,3,4,5,6,7"
    labels, manifest = _freeze(
        ["source_port", "destination_port"], [(row, expected), (row + "\n", expected)]
    )
    assert manifest["records"] == 1
    trial = score(FIREWALL, "swap_ports", labels)
    assert trial["status"] == status and trial["parse_errors"] == 0
    assert trial["compared"] == len(expected)
    assert row not in str(trial)


def test_batch_boundary_preserves_a_failure():
    labels, _ = _freeze(
        ["source_port"],
        [
            (f"443,443,0,0,allow,{n},2,3,4,5,6,7", {"source_port": 443 if n else 80})
            for n in range(33)
        ],
    )
    trial = score(FIREWALL, "control", labels)
    assert trial["status"] == "failed"
    assert trial["records"] == {"failed": 1, "passed": 32}


@pytest.mark.parametrize("contrast", [None, 0, 32])
@pytest.mark.parametrize("variant", ["control", "swap_ports"])
def test_direction_across_batches(contrast, variant):
    rows = []
    for n in range(33):
        port = 1234 if n == contrast else 443
        rows.append(
            (
                f"{port},443,0,0,allow,{n},2,3,4,5,6,7",
                {"source_port": port, "destination_port": 443},
            )
        )
    batches, _ = _freeze(["source_port", "destination_port"], rows)
    trial = score(FIREWALL, variant, batches)
    assert trial["compared"] == 66
    if contrast is None:
        assert trial["status"] == "partially_assessed"
        assert trial["records"] == {"partially_assessed": 33}
    elif variant == "control":
        assert trial["status"] == "passed" and trial["records"] == {"passed": 33}
    else:
        assert trial["status"] == "failed" and trial["mismatches"] == 2
