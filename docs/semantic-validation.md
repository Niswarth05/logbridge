# Independent semantic validation

A parser can extract every column correctly and still reverse two IP addresses. Start with a producer specification, a controlled event or a separately reviewed record. Write the expected normalized values before running the candidate. Never fill the label file from the candidate's output or mappings. The tool can enforce a separate input, but it cannot establish the quality or independence of the author's evidence.

## Run the endpoint check

Run from a source checkout or unpacked source distribution. These [synthetic labels](../datasets/samples/semantic-validation/README.md) identify the initiating client as the first IP and the destination server as the second.

```sh
lab=datasets/samples/semantic-validation
logbridge parser validate-semantics "$lab/correct.json" "$lab/endpoints.json"
logbridge parser validate-semantics "$lab/reversed.json" "$lab/endpoints.json" --json
```

The first command compares six values and exits 0. The second exits 1 with four mismatches. For sample `deny`, the expected source IP is `192.0.2.10` and the reversed parser emits `198.51.100.1`. Both definitions can pass structural checks.

## Expectation format v1

```json
{
  "schema_version": 1,
  "fields": ["source_ip", "destination_ip", "destination_port", "action"],
  "samples": [
    {
      "id": "deny",
      "record": "SYN-FW|192.0.2.10|198.51.100.1|DENY",
      "expected": {"source_ip": "192.0.2.10", "destination_port": null, "action": "block"}
    }
  ]
}
```

The author defines the assessment scope in `fields`. Every listed field counts once per sample, even when the parser has no corresponding mapping. The example asserts an absent destination port and leaves the destination IP unassessed. With the correct definition it yields three comparisons out of four and exits 3. Use `null` only when absence is known. Use an omitted key for uncertainty. A non-null expectation fails when the actual field is missing.

- Each sample requires exactly `id`, `record` and `expected`. IDs are unique, start with an ASCII letter or digit, and may also contain dots, underscores and hyphens up to 64 characters total. The parser receives the record unchanged. Duplicate bodies, including copies with different line endings, are rejected.
- Declare at least one unique supported field. Each expected object can contain any subset of those names. An empty object supplies no evidence and skips parsing that record. Labels never influence extraction.
- Use UTF-8 JSON, at most 256 KiB and 1–256 single-line samples, each up to 64 KiB including an optional LF or CRLF. Use regular files. Symlinks, duplicate keys, extra properties, control characters in records other than horizontal tabs and the optional ending, and incompatible types are rejected before evaluation.

| Fields | Comparison |
| --- | --- |
| `source_ip`, `destination_ip` | Equivalent IPv4 or IPv6 text compares by canonical address. |
| `source_port`, `destination_port`, `http_status`, `response_body_bytes` | JSON integers only. Ports 0–65535, HTTP 100–599, bytes 0–9223372036854775807. |
| `invalid_user` | JSON boolean, distinct from 0 and 1. |
| `normalized_timestamp` | Same UTC instant, to microseconds. Use `YYYY-MM-DDTHH:MM:SS` with optional 1–6 fractional digits and `Z` or a known numeric offset such as `+05:30`. Missing offsets and `-00:00` are invalid. |
| `category`, `event_type`, `source_type` | Required nonempty text if asserted. These three fields cannot be null. |
| `original_timestamp`, `network_protocol`, `action`, `outcome`, `input_interface`, `output_interface`, `username`, `auth_method`, `http_method`, `request_target`, `http_version`, `referer`, `user_agent` | Exact, case-sensitive text. No implicit semantic aliases or trimming. |

## Decisions and diagnostics

| Exit | Status | Meaning |
| ---: | --- | --- |
| 0 | `passed` | All declared sample-field pairs were compared and matched. |
| 1 | `failed` | A field differed or a labeled record failed parsing. This takes precedence over gaps. |
| 2 | Input error | Invalid arguments, definition or expectations. Read stderr for the diagnostic. |
| 3 | `partially_assessed` | At least one comparison matched, with outstanding gaps and no failure. |
| 3 | `unassessed` | No labels supplied evidence for any comparison. |

`--json` emits a single deterministic report with counts, ordered samples and field decisions. Each comparison includes canonical expected and actual values. A rejected record has `parse_error: true`, no actual values and zero comparisons. An unlabeled field has only its status. Handle reports as sensitive because labels and values can identify users or endpoints. Reports omit raw records, parser exception text, generated IDs and processing times.

The CLI uses explicit definition parsing for schemas v1 and v2. It does not test automatic selection, validate fields outside the declared scope, access SQLite or change approval state. Parser warnings alone do not establish semantic errors. [Parser Studio](#parser-studio) uses this same engine when testing and approving a draft.

## Parser Studio

After **Generate definition**, choose a local UTF-8 JSON file under **Independent expectations**. File selection runs both checks. **Test samples** without a file runs structural checks and reports an unassessed independent review. The sample selector opens the first failing example when present. A dash marks an unavailable comparison. A displayed `null` is an explicit value.

Try this separate synthetic observation with the [firewall walkthrough](studio.md#approve-and-inspect-a-parser-version). Save the JSON below as `firewall-review.json`. It addresses the key-value firewall in `advanced-discovery.txt`. The CLI example above uses a different, delimited format.

```json
{
  "schema_version": 1,
  "fields": ["source_ip", "destination_ip", "source_port", "destination_port", "network_protocol", "action"],
  "samples": [{
    "id": "client-denied",
    "record": "SRC=192.0.2.45 DST=198.51.100.8 SPT=50501 DPT=443 PROTO=TCP ACTION=DENY",
    "expected": {
      "source_ip": "192.0.2.45", "destination_ip": "198.51.100.8",
      "source_port": 50501, "destination_port": 443, "network_protocol": "TCP", "action": "block"
    }
  }]
}
```

With all six suggested assignments, expect six matches. Reverse the IP assignments and the structural checks can still pass while the two endpoint comparisons fail. Fix the assignments and test again. If the label itself is incorrect, verify the source independently before changing it.

A structural failure or independent failure blocks approval. For partial or unassessed results, **Review and register** requires a separate semantic risk acknowledgement. This includes files containing only empty expectations. Acknowledging a warning or confirming approval alone cannot substitute for that decision.

The server checks the uploaded byte snapshot. Editing a local file on disk does not update it. Select the revised file again. Reconfiguring or remapping clears the displayed results. Only aggregate evidence is saved on approval. Avoid copying sensitive values into notes. See the [receipt and retry contract](registry.md#local-api).

## Synthetic benchmark

Run `python -m benchmarks.semantic_validation` from the checkout. The [case plan](../datasets/samples/semantic-validation/README.md) and five label files preceded candidate evaluation. The benchmark modifies only candidate definitions in memory. A parser rejection invalidates the benchmark run. Each case is a definition paired with a label set. Some cases reuse records and are not independent population samples.

| Evidence | Correct candidates | Faulty candidates | Decisions |
| --- | ---: | ---: | --- |
| Full | 4 | 8 | 4 passed, 8 failed |
| Only one action labeled | 1 | 1 | Both partially assessed |
| No labels | 1 | 1 | Both unassessed |

All eight fully labeled faults were detected. They covered reversed IPs, reversed ports, inverted actions, inverted login outcomes, upstream HTTP status, swapped protocols, wrong epoch units and an omitted destination IP. Across all ten faulty pairs, detection was 8/10 (80%). Counting abstentions as missed detections gives two false negatives. Neither received a pass. Zero of six correct pairs failed. Four correct pairs passed and two were inconclusive.

Decision coverage was 12/16 (75%). Field coverage was 86/102 (84.3%). Sparse labels did not identify endpoint direction. Even full labels can miss a swap when the two observed values are identical. Choose different endpoints, multiple outcomes and representative boundary cases. These controlled results do not estimate accuracy on unseen production formats.

The [external evaluation](release-readiness-0.6.0.md#external-records) reproduces this limit with five equal-port firewall records. Keep these outcomes separate from the synthetic benchmark.
