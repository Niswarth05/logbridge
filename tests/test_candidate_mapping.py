"""Exercise the read-only projection of Stage 3 evidence."""

import json
from copy import deepcopy

import pytest

from logbridge.candidate_mapping import suggest_mappings
from logbridge.unknown_analysis import analyze_samples


@pytest.mark.parametrize(
    ("key", "target"),
    [
        ("src", "source_ip"),
        ("SrC_iP", "source_ip"),
        ("Source_IP", "source_ip"),
        ("dst", "destination_ip"),
        ("dSt_ip", "destination_ip"),
        ("Destination_iP", "destination_ip"),
    ],
)
@pytest.mark.parametrize(
    ("addresses", "types"),
    [
        (["192.0.2.1", "192.0.2.2"], {"ipv4": 2}),
        (["2001:db8::1", "2001:db8::2"], {"ipv6": 2}),
        (["2001:db8::1", "192.0.2.1"], {"ipv4": 1, "ipv6": 1}),
    ],
)
def test_exact_aliases(key, target, addresses, types):
    records = [f"{key}={address}" for address in addresses]
    records.extend([records[0] + "\n", records[0] + "\r\n"])
    result = suggest_mappings(analyze_samples(records))
    assert result["mapping_version"] == 1
    assert result["distinct_samples"] == result["duplicate_samples"] == 2
    assert result["unresolved"] == result["warnings"] == []
    (item,) = result["suggested"]
    assert item["key"] == key and item["target"] == target
    assert item["position"] == 0 and item["support"] == 2
    assert item["types"] == types and item["rationale"]


@pytest.mark.parametrize(
    ("key", "reason"),
    [
        *((k, "ambiguous_role") for k in ("peer", "Remote", "HOST", "address", "Ip")),
        *(
            (k, "unsupported_key")
            for k in (
                "srcip",
                "X_SRC",
                "src.ip",
                "destination",
                "ſrc",
                "SRC_PORT",
                "proto",
                "action",
                "status",
                "timestamp",
                "outcome",
            )
        ),
        ("source-destination", "conflicting_label"),
        ("DsT.Src_IP", "conflicting_label"),
        ("notsrc_dst", "unsupported_key"),
    ],
)
def test_labels_are_exact_and_ascii_only(key, reason):
    evidence = analyze_samples(["SRC=192.0.2.1", "SRC=192.0.2.2"])
    # Test even keys outside the current lexer's grammar.
    evidence["fields"][0]["key"] = key
    evidence["key_support"] = {key: 2}
    result = suggest_mappings(evidence)
    assert result["suggested"] == []
    (item,) = result["unresolved"]
    assert item["key"] == key and item["reason"] == reason


def test_stable_address_and_sensitive_literals_are_not_published():
    records = [f"SECRET SRC=192.0.2.5 password=privateValue seq={n}" for n in (1, 2)]
    analysis = analyze_samples(records)
    assert analysis["fields"][1]["stable_literal"] == "192.0.2.5"
    analysis.update(
        filename="private.log",
        sender_ip="192.0.2.7",
        raw_record=records[0],
        payload="payload-secret",
        warnings=["untrusted prose"],
    )
    before = deepcopy(analysis)
    result = suggest_mappings(analysis)
    assert analysis == before
    (item,) = result["suggested"]
    assert item["position"] == 1 and item["support"] == 2
    assert [row["position"] for row in result["unresolved"]] == [0, 2, 3]
    assert result["unresolved"][0]["reason"] == "unlabeled_position"
    assert "key" not in result["unresolved"][0]
    for value in (
        "SECRET",
        "private",
        "192.0.2.",
        "payload-secret",
        "untrusted prose",
        "stable_literal",
    ):
        assert value not in json.dumps(result)
    item["types"].clear()
    assert analysis == before


@pytest.mark.parametrize("bad", ["", '"192.0.2.2"', "123", "invalid", "192.0.2.1:23"])
def test_one_incompatible_observation_vetoes_only_that_alias(bad):
    analysis = analyze_samples(
        ["SRC=192.0.2.1 source_ip=192.0.2.3", f"SRC={bad} source_ip=2001:db8::3"]
    )
    result = suggest_mappings(analysis)
    assert [(r["key"], r["target"]) for r in result["suggested"]] == [
        ("source_ip", "source_ip")
    ]
    assert [r["reason"] for r in result["unresolved"]] == ["incompatible_type"]


def test_all_competitors_withheld_in_input_position_order():
    keys = ["SRC", "DST", "src_ip", "dst_ip", "source_IP", "dst"]
    evidence = analyze_samples(
        [
            " ".join(f"{key}={address}" for key in keys)
            for address in ("2001:db8::1", "192.0.2.2")
        ]
    )
    result = suggest_mappings(evidence)
    assert not result["suggested"]
    assert [r["key"] for r in result["unresolved"]] == keys
    for index, row in enumerate(result["unresolved"]):
        assert row["position"] == index and row["reason"] == "target_collision"
        assert row["contested_target"] == (
            "destination_ip" if index % 2 else "source_ip"
        )
    evidence["fields"].reverse()
    assert suggest_mappings(evidence) == result


def test_stable_json_even_if_report_entries_are_reordered():
    analysis = analyze_samples(
        ["DST=192.0.2.2 SRC=2001:db8::1", "DST=2001:db8::2 SRC=192.0.2.1"]
    )
    expected = suggest_mappings(analysis)
    assert [r["key"] for r in expected["suggested"]] == ["DST", "SRC"]
    analysis["fields"].reverse()
    for item in analysis["fields"]:
        item["types"] = {"ipv6": 1, "ipv4": 1}
    assert json.dumps(suggest_mappings(analysis)) == json.dumps(expected)


@pytest.mark.parametrize(
    "changes",
    [
        {"layout_support": 1},
        {"distinct_samples": 1},
        {"duplicate_samples": -1},
        {"retained_samples": 17, "duplicate_samples": 15},
        {"retained_samples": 2.0},
        {"status": []},
        {"layout": "delimited"},
        {"layout": None},
        {"assignment": ":"},
        {"key_support": {}},
        {"key_support": []},
        {"delimiter_support": {" ": 2, "|": 1}},
        {"fields": [1]},
        {"fields": [{"position": False}]},
        {"fields": None},
        {"fields": [{"position": 0, "key": []}]},
    ],
)
def test_inconsistent_report_prevents_all_suggestions(changes):
    evidence = analyze_samples(
        ["SRC=192.0.2.1 DST=192.0.2.2", "SRC=192.0.2.3 DST=192.0.2.4"]
    )
    result = suggest_mappings({**evidence, **changes})
    assert not result["suggested"] and result["warnings"]


def test_no_artificial_positions_or_repeated_keys():
    for invalid in ({}, None, ["bad"]):
        result = suggest_mappings(invalid)
        assert result["suggested"] == result["unresolved"] == []
        assert result["warnings"] == ["insufficient_evidence"]
    evidence = analyze_samples(
        ["SRC=192.0.2.1 DST=192.0.2.2", "SRC=192.0.2.3 DST=192.0.2.4"]
    )
    evidence["fields"][1]["key"] = "SRC"
    assert suggest_mappings(evidence)["warnings"] == ["ambiguous_layout"]
    evidence["fields"][1]["position"] = 0
    result = suggest_mappings(evidence)
    assert result["suggested"] == result["unresolved"] == []
    assert result["warnings"] == ["ambiguous_layout"]


@pytest.mark.parametrize(
    "change",
    [
        {"support": 1},
        {"support": None},
        {"types": None},
        {"types": []},
        {"types": {}},
        {"types": {"ipv4": 1}},
        {"types": {"ipv4": 2.0}},
        {"types": {"ipv4": True, "ipv6": 1}},
        {"types": {"ipv4": 3, "ipv6": -1}},
        {"types": {"ipv4": 2, "text": 1}},
        {"distinct_values": 1, "stable": True},
        {"distinct_values": 3},
        {"stable": True},
    ],
)
def test_partial_or_invalid_field_evidence(change):
    evidence = analyze_samples(["SRC=192.0.2.1", "SRC=2001:db8::2"])
    evidence["fields"][0].update(change)
    result = suggest_mappings(evidence)
    assert not result["suggested"]
    assert result["unresolved"][0]["reason"] == "insufficient_evidence"


def test_support_precedes_label_and_type_checks():
    evidence = analyze_samples(["SRC=bad peer=1", "SRC=worse peer=2"])
    del evidence["fields"][0]["support"]
    evidence["key_support"]["peer"] = 1
    result = suggest_mappings(evidence)
    assert [item["reason"] for item in result["unresolved"]] == [
        "insufficient_evidence"
    ] * 2
    assert result["unresolved"][0]["support"] is None
