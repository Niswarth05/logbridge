"""Synthetic controls for the optional, offline real-corpus scorer."""

import pytest
from benchmarks.real.independent import FIREWALL, _freeze, score


@pytest.mark.parametrize(
    ("ports", "expected", "status"),
    [
        ("1234,443", {"source_port": 1234, "destination_port": 443}, "failed"),
        ("443,443", {"source_port": 443, "destination_port": 443}, "passed"),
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
