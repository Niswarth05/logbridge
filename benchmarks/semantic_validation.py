"""Run hand-labeled synthetic comparisons, including faults hidden by missing labels."""

import json
from dataclasses import replace
from pathlib import Path

from logbridge.expectations import Expectations, load_expectations
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.definition import parse_definition
from logbridge.semantic_validation import ValidationReport, validate_samples

ROOT = Path(__file__).resolve().parents[1] / "datasets/samples"
LAB = ROOT / "semantic-validation"
DEFINITIONS = ROOT / "declarative/definitions"


def _evaluate(definition: dict, labels: Expectations) -> ValidationReport:
    parser = DeclarativeParser(parse_definition(json.dumps(definition).encode()))
    return validate_samples(parser.parse, labels)


def run() -> dict:
    """Score parser/label pairs. Never use a parser output to generate a label."""
    rows = []

    def score(
        name: str,
        path: Path,
        labels: Expectations,
        faulty: bool = False,
        **changes: dict | None,
    ) -> None:
        definition = json.loads(path.read_bytes())
        mappings = []
        for mapping in definition["mappings"]:
            patch = changes.get(mapping["target"], {})
            if patch is not None:
                mappings.append(mapping | patch)
        definition["mappings"] = mappings
        report = _evaluate(definition, labels)
        errors = sorted(
            {
                field
                for row in report["samples"]
                for field, result in row["fields"].items()
                if result["status"] == "failed"
            }
        )
        rows.append(
            {
                "case": name,
                "faulty": faulty,
                "status": report["status"],
                "fields_failed": errors,
                "parse_errors": report["parse_errors"],
                "compared": report["compared"],
                "total": report["total"],
            }
        )

    endpoint = LAB / "correct.json"
    reverse = LAB / "reversed.json"
    traffic = LAB / "traffic.json"
    auth = DEFINITIONS / "lab-auth.json"
    web = DEFINITIONS / "lab-gateway.json"
    addresses = load_expectations(LAB / "endpoints.json")
    flows = load_expectations(LAB / "flow.json")
    logins = load_expectations(LAB / "auth.json")
    requests = load_expectations(LAB / "http.json")
    sparse = load_expectations(LAB / "sparse.json")

    score("firewall", endpoint, addresses)
    score("flow", traffic, flows)
    score("authentication", auth, logins)
    score("gateway", web, requests)
    score("reversed_ips", reverse, addresses, True)
    score(
        "inverted_actions",
        endpoint,
        addresses,
        True,
        action={"values": {"ALLOW": "block", "DENY": "allow"}},
    )
    score("missing_destination", endpoint, addresses, True, destination_ip=None)
    score(
        "reversed_ports",
        traffic,
        flows,
        True,
        source_port={"source": "server"},
        destination_port={"source": "client"},
    )
    score(
        "protocol",
        traffic,
        flows,
        True,
        network_protocol={"values": {"6": "UDP", "17": "TCP"}},
    )
    score("epoch_units", traffic, flows, True, timestamp={"type": "unix_milliseconds"})
    score(
        "outcome",
        auth,
        logins,
        True,
        outcome={"values": {"OK": "failure", "BAD": "success"}},
    )
    score("status", web, requests, True, http_status={"source": "upstream"})
    for name, evidence in [
        ("sparse", sparse),
        ("empty", replace(sparse, samples=sparse.samples[1:])),
    ]:
        score(name, endpoint, evidence)
        score(name + "_reversed", reverse, evidence, True)

    # A structural rejection is not evidence of detecting a semantic fault.
    if any(row["parse_errors"] for row in rows):
        raise RuntimeError("Benchmark requires structurally valid candidates.")
    bad = [row for row in rows if row["faulty"]]
    good = [row for row in rows if not row["faulty"]]
    detected = sum(row["status"] == "failed" for row in bad)
    return {
        "cases": rows,
        "faulty": len(bad),
        "correct": len(good),
        "detected": detected,
        "false_positives": sum(row["status"] == "failed" for row in good),
        "false_passes": sum(row["status"] == "passed" for row in bad),
        "false_negatives_including_abstentions": len(bad) - detected,
        "decisive": sum(row["status"] in ("passed", "failed") for row in rows),
        "compared": sum(row["compared"] for row in rows),
        "total": sum(row["total"] for row in rows),
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
