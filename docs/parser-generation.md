# Generate and test a parser in Studio

Start with the [synthetic discovery walkthrough](studio.md#explore-unknown-groups-in-parser-studio). Open a group, choose **Suggested mappings → Edit mappings**, and review each assignment. After successful validation, choose **Generate parser**. This opens a local configuration form. No parser is active at this point.

## What each step proves

| Step | Evidence |
| --- | --- |
| Mapping validation | Each selected target is compatible with all distinct, aligned sample bodies. A human still needs to establish its role. |
| Generation | The server reconstructs the mappings and builds deterministic JSON from the retained evidence and explicit settings. |
| Definition validation | The same versioned loader as the CLI checks the generated UTF-8 bytes before Studio displays the definition. |
| Testing | The existing declarative engine runs in memory. A pass applies only to the selected revision, tested controls and known parsers. |
| Export | **Copy definition** and **Download JSON** transfer the draft to the local clipboard or a file. They do not change the running service. |
| Independent validation | The server compares the draft with separately supplied labels. Missing labels count as evidence gaps. |
| Approval and registration | Failed checks block registration. Incomplete coverage requires explicit risk acknowledgement. [Review and register](registry.md) to save one inactive version. |
| Activation | A separate [confirmed change](registry.md#activation-and-version-management) enables an approved version for future ingestion. Historical events stay unchanged. |

### Checking endpoint direction

Suppose a source specification defines the columns as marker, client IP, server IP and action. In the synthetic record `SYN-FW|192.0.2.10|198.51.100.1|DENY`, the client initiated the connection.

| Assignment | Preview source IP | Preview destination IP | Field mismatches |
| --- | --- | --- | --- |
| Client → source, server → destination | `192.0.2.10` | `198.51.100.1` | 0 |
| Server → source, client → destination | `198.51.100.1` | `192.0.2.10` | 0 |

Both addresses pass IP validation. The [sample checker](../src/logbridge/parser_testing.py) reads the columns separately from the generated extractor, but uses the draft’s own positions and targets to compute expected values. Reversing the assignments reverses both the output and the expectation. Detection controls check overlap with other formats and cannot settle endpoint direction.

Before approving, use a known event with distinct endpoints. Compare **Preview event** with the producer’s field definitions or a controlled observation. Leave uncertain roles unmapped. After exporting the draft, run the [independent CLI check](semantic-validation.md) with separately authored labels. Alternatively, import those labels under [Independent expectations](semantic-validation.md#parser-studio) to include the check in Studio approval.

### Configure and review

Choose a unique lowercase parser ID such as `demo-firewall`, a display name and a parser version such as `1.0.0`. The Studio version profile accepts one to three decimal components and an optional suffix such as `-beta.1` or `+local` within 64 characters. The general [version 1 loader](parser-definitions.md) still permits other printable version strings. The server rejects built-in IDs and prevents a new parser from claiming an ID already used in saved events. A previously registered ID can receive additional approved versions. Historical ID lookup can scan the event table. Separately managed CLI directories are invisible to the server.

Enter and confirm the category, event type and source type yourself. Independently review and confirm the detection rule. Changing either section clears its confirmation. **Generate definition** runs the server-side checks. Use **Edit configuration** to revise settings and regenerate, or **Edit mappings** to return to field decisions. Leaving the workflow discards the in-memory draft. Save any needed definition explicitly before leaving.

## Review native columns

Open **Columns** on a group containing only data rows. The independent [column analysis](unknown-records.md#native-column-analysis) can find a consistent tabular layout even when Structure reports mixed delimiters. Resolve competing candidates deliberately. The server requires two distinct complete bodies with a consistent width. Fingerprint groups are never merged.

- Leave the header blank for numbered positions or paste a single header in the chosen dialect. Confirm its order against the source specification. For label matching only, spaces become underscores. The existing field vocabulary and type checks apply. No address direction comes from position.
- For Zeek, paste a tab-separated `#fields` declaration. A leading `#separator \x09` is supported. The other recognized declarations are `#set_separator`, `#empty_field`, `#unset_field`, `#path`, `#open` and `#types`. Each can appear once. The type count must agree with the width. Only the names become labels. Metadata cannot configure conversions, choose roles, change the selected separator or replace placeholders. Supply up to eight lines and 8,192 characters. Keep data, comments and closing notices out of this input.
- The [synthetic TSV](../datasets/samples/native-columns.tsv) uses the header below. Assign the first four roles manually from the known originator and responder schema. Accept the protocol suggestion. Keep the final label cell intact. These names alone lack typed connection metadata. Zeek backslash decoding and automatic expansion of space-separated suffixes are unsupported.

```text
#separator \x09
#fields	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	labels
```

**Explicit selection only** is the default. **Automatic · Network flow** requires two validated IPs, both ports and a supported protocol. Review the [v2 constraints](parser-definitions.md#version-2) before confirming. A matching control from a second fingerprint can block automatic approval even when the groups belong to one real format. Return to Columns and use explicit selection if that happens.

For the API, read `GET /analysis` and inspect `native`. Use the same origin, token, body limit and group path as the local API below. Submit `POST /columns` with the current `revision` and the following `positional` object. The response includes suggestions, abstentions, types and selection mode. No source rows are returned.

```json
{"delimiter": ",", "header": "SRC,DST,Destination Port,Protocol,Note,Spare", "automatic": false, "confirmed": true}
```

For a confirmed Zeek `conn` header with `ts` declared as `time`, explicitly checking the Unix seconds option adds `zeek_time: true` to this object. Changing the metadata clears this choice. Other layouts reject the option. The default is false.

Keep this object under `positional` on validation, generation, test and registration requests. Include every assignment with its exact zero-based position and supplied label, or null for an unlabeled position. Supply an empty `settings.prefix` and empty `settings.contains` array. The server reconstructs evidence at every step. Decisions identify accepted suggestions, overrides, manual assignments and unmapped fields. Only confirmed header names enter exported definitions. Never paste sensitive values into labels.

## Version 1 detection policy

All records must have one aligned layout and separator with at least two distinct bodies. Duplicates contribute to test totals but add no detection evidence.

- With a leading key, the prefix is its exact name plus `=`. Select two to eight additional distinct key boundaries. A boundary includes the literal separator, the exact key and `=`. Keys used for detection must have at least two characters. For the firewall example the prefix is `SRC=` and two of the available conditions are ` DST=` and ` PROTO=`. Keep the leading spaces. The proposed selection includes up to eight keys and remains unconfirmed.
- For a positional layout or a bare leading marker, Studio never suggests sample text. Supply a known, stable format tag yourself. The current conservative policy accepts two to 24 uppercase ASCII letters followed by a hyphen or underscore and one of `FW`, `FIREWALL`, `AUTH`, `GATEWAY`, `WEB`, `AUDIT`, `LOG`, `NET`, `VPN` or `SEC`. For example, enter `SYN-FW` for `SYN-FW|DENY|192.0.2.3`. Studio appends the separator. A leading key-value marker can also require observed key boundaries.
- A group with a variable first positional field, a single key, an unstable layout or an unsupported tag cannot safely generate a prefix under this policy. Do not repurpose usernames, IDs, passwords, addresses or dates as markers. Stability alone cannot establish that a value is a format tag.
- Version 1 uses a case-sensitive prefix and literal substring checks. It cannot guarantee field order or distinguish all formats sharing keys. A match on an unrelated control fails the test even if every retained record parsed. Review false positives before any external use.

## Mapping and extraction limits

Generated key-value definitions use the observed separator and `=`. Delimited definitions use `field_0`, `field_1` and so on. Mapped fields are required by default. When a related key-value family shows absence or empties, Studio excludes that key from bulk acceptance. Generation rechecks related evidence inside the draft snapshot. It emits `required: false` for a selected optional v1 key and rejects its use as a required detection boundary. Related evidence never adds a mapping. Unassigned keys and positions survive as unmapped fields, and bare key-value markers survive as unmapped tokens. The original log and line ending are preserved. Version 1 blocks layouts where literal splitting differs from the aligned evidence, including quoted delimiters and repeated spaces that would shift positions. A bare key-value marker cannot be mapped.

Both endpoint roles use `ip` for addresses and `port` for ports. HTTP status uses the integer target. Protocol, action and authentication outcome use explicit enums with [approved translations](candidate-mapping.md#translation-boundaries). The definition lists upper- and lowercase spellings and compatible observed mixed-case variants. A new spelling outside those exact translations may fail. Arbitrary client translations are rejected.

A reviewed `original_timestamp` maps to the schema's virtual `timestamp` target. Explicit [Unix units](parser-definitions.md#unix-time) select their own conversion type. Offset-bearing ISO timestamps normalize to UTC. Offset-free ISO timestamps retain the original text and a warning with no inferred instant. Negative zero offsets keep the existing unknown-local-offset warning. Bracketed access-log dates can be valid structural evidence but the version 1 timestamp conversion cannot represent them. Generation blocks that mapping with a field diagnostic.

## Testing and privacy

**Test samples** checks every retained copy, including duplicates, with the existing detector and parser. It compares normalized values against the original tokenizer positions, including timestamp text, UTC conversion and the full raw record. The report separates misses, parse failures, mismatched fields, warnings, unmapped fields and bare tokens. A warning alone permits a pass. A detection miss, parse failure, field mismatch, possible false positive or overlap with a registered detector fails the test.

Six synthetic controls cover built-in and unrelated formats. The newest retained record from each of up to 32 other recently seen groups is also checked. Similar groups may intentionally share a rule. Review any reported overlap. This bounded check cannot establish universal coverage or rule out every conflict.

Structural reports omit raw records and normalized event values. Independent comparisons include labeled expected and actual values. **Preview event** reruns checks and reveals one temporary event, including its raw log and unmapped values. **Hide preview** clears it. Event IDs and processing times are newly generated. Drafts and previews stay in memory. Explicit registration saves the definition and a summary of the tests. Treat field names, exported definitions, clipboard contents and screenshots as potentially sensitive.

## Local API

Both endpoints below use POST under `/api/v1/unknown/groups/{group_id}`. Use the server's exact origin, local Host and `X-LogBridge-CSRF` token from `GET /api/v1/imports/csrf`. Use uncompressed UTF-8 JSON. The draft is limited to 16 KiB. Test and registration requests may additionally carry `expectations_base64`, standard Base64 of the exact UTF-8 file bytes (256 KiB decoded maximum). The configured upload limit caps the complete request. Responses use `Cache-Control: no-store` with a 512 KiB limit, raised to 2 MiB for labeled test results. Definitions are limited to 64 KiB and 64 positions. Each selected group contains at most 16 retained samples of 64 KiB each.

1. Read `GET /suggestions` under the group path for the revision, fields and `detection` options. Start with the [complete validation request](candidate-mapping.md#request). Add a `settings` object like the following for `POST /generate-parser`.

```json
{
  "parser_id": "demo-firewall",
  "name": "Synthetic firewall",
  "version": "1.0.0",
  "category": "network",
  "event_type": "firewall",
  "source_type": "lab",
  "prefix": "SRC=",
  "contains": [" DST=", " SPT=", " DPT=", " PROTO=", " ACTION="],
  "confirm_metadata": true,
  "confirm_detection": true
}
```

2. The result contains `group_id`, `revision`, `definition`, `definition_sha256` and `warnings`. The digest covers two-space-indented UTF-8 JSON with a final LF. This binds the test to the reviewed bytes. It is not a signature.
3. Send the same generation request plus `definition_sha256` to `POST /test-parser`. Omit `preview_index` for diagnostics only or specify a zero-based index in newest-first sample order for one preview. The server regenerates the definition and rejects a digest mismatch. The optional `expectations_base64` supplies independent labels. The server rejects client definitions, claimed results and substitutions for retained samples. It issues a short-lived [review token](registry.md) only when structural checks pass and the independent review has no failure.
4. HTTP 200 reports completed checks. The existing `passed` flag is structural only. Read `semantic.status`, `semantic.samples` and the counts `compared`, `total`, `parse_errors`, `mismatches` independently. Missing expectations give `unassessed` with zero comparisons. A semantic failure can coexist with `passed: true` and never issues a receipt. A stale revision or changed definition returns 409. Refresh the group after an eviction. An absent group returns 404 and invalid settings or mappings return 422. Field-specific errors include the zero-based `position` when applicable.

## Reproduce the CLI comparison

Download the six-field firewall example as `demo-firewall.json` into a directory outside any active parser directory. Run from the project root with the virtual environment active.

```sh
work=$(mktemp -d)
head -n 3 datasets/samples/advanced-discovery.txt > "$work/firewall.txt"
logbridge parser validate "$HOME/Downloads/demo-firewall.json"
logbridge parser test "$HOME/Downloads/demo-firewall.json" "$work/firewall.txt"
```

The first record has `source_ip=192.0.2.10`, `destination_port=443`, `network_protocol=TCP` and `action=block`. Match events by raw log because the CLI reads file order and Studio reads newest first. Exclude only the event ID and processing time when comparing otherwise identical JSON. The [offline browser suite](../tests/browser_generation.py) performs this comparison for all five synthetic drafts in temporary directories and writes a synthetic export archive alongside its screenshots.
