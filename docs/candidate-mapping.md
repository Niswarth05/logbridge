# Candidate field mappings and draft validation

`unknown suggest` reviews one retained group offline. It explains each aligned position and leaves uncertain roles unresolved. No suggestion transforms a value, creates an event, generates a definition or activates a parser.

## Try it

Use the [four-group walkthrough](../README.md#review-candidate-field-mappings) or select a group from an existing discovery database.

```sh
logbridge unknown list --db events.sqlite3
logbridge unknown analyze "$group_id" --db events.sqlite3 --json
logbridge unknown suggest "$group_id" --db events.sqlite3
logbridge unknown suggest "$group_id" --db events.sqlite3 --json
```

Each inspection uses one read-only snapshot. Analysis and mapping examine the full retained group without pagination. Zero suggestions is a successful result. Missing groups or databases return 1 with a diagnostic on stderr. Invalid arguments return 2.

In the [synthetic file](../datasets/samples/advanced-discovery.txt), the firewall group supports both addresses, both ports, protocol and action. The web group supports a client address, HTTP status and a timestamp with full UTC eligibility. One authentication record lacks an offset, so the original timestamp qualifies but group-wide UTC normalization does not. A fourth group contains two generic keys and only one recognized protocol in two bodies. All three positions stay unresolved.

## Architecture and compatibility

The CLI calls `analyze_group(..., mapping_evidence=True)` and passes the result to the pure function `logbridge.candidate_mapping.suggest_mappings(analysis: Mapping[str, object]) -> dict[str, object]`. The [optional evidence extension](unknown-records.md#optional-validation-evidence) counts successful validations during bounded analysis. The mapper never reads raw records, tokenizes text or queries a database.

- Default Stage 3 analysis and the `unknown analyze` CLI retain their original output. Passing that report directly to the mapper preserves mapping version 1, the Stage 4A IP-only rules. No value is inferred from a stable literal.
- Internal `evidence_version: 1` enables mapping version 2, used by `unknown suggest`. The top-level keys and Stage 4A address decisions are preserved. Version 2 adds the field vocabulary and a per-decision `evidence` object. An unsupported evidence version prevents suggestions.
- The CLI adds `group_id`. The pure result contains `mapping_version`, `analysis_status`, `distinct_samples`, `duplicate_samples`, `suggested`, `unresolved` and `warnings`. Each array follows ascending zero-based position. A missing key is omitted. Unavailable counts or an unknown status are null.

## Eligibility and vocabulary

Require `status=inferred`, `layout=key_value`, assignment `=`, at least two distinct bodies and full layout support. Stage 3 removes one final LF or CRLF before exact body comparison. Total occurrences, evictions and duplicates add no support. The retained total must equal distinct plus duplicate counts. The bounds are 16 retained samples, 65,536 bytes per record and 64 positions.

Positions must be unique and contiguous. One bare leading marker is allowed. Ordered keys must be unique and agree with the key-support table. A single key needs no delimiter. Multiple positions require one consistent delimiter. Every target requires full key and field support, positive type counts totaling that support, consistent stability and successful validation across **every** distinct body.

Original spellings are preserved. The following core vocabulary is extended by the [whole-name rules](#whole-name-rules). A quoted key-value token or empty token cannot qualify for a required assignment.

| Event target | Input keys | Required evidence |
| --- | --- | --- |
| `source_ip` | `SRC`, `SRC_IP`, `SOURCE_IP` | IPv4 or IPv6, including a mixture |
| `destination_ip` | `DST`, `DST_IP`, `DESTINATION_IP` | Same address checks |
| `source_port` | `SPT`, `SPORT`, `SRC_PORT`, `SOURCE_PORT` | One to five ASCII digits, 0–65535 |
| `destination_port` | `DPT`, `DPORT`, `DST_PORT`, `DESTINATION_PORT` | Same port checks |
| `network_protocol` | `PROTO`, `PROTOCOL`, `NETWORK_PROTOCOL` | TCP, UDP, ICMP or ICMPv6 |
| `action` | `ACTION`, `ACT`, `FIREWALL_ACTION` | Recognized firewall verdict |
| `outcome` | `AUTH_OUTCOME`, `AUTH_RESULT`, `AUTHENTICATION_OUTCOME` | Recognized authentication result |
| `http_status` | `HTTP_STATUS`, `HTTP_STATUS_CODE`, `HTTP_RESPONSE_STATUS` | Exactly three ASCII digits, 100–599 |
| `original_timestamp` | `TIMESTAMP`, `EVENT_TIMESTAMP`, `EVENT_TIME` | Complete calendar-valid timestamp under the rules below |

The shared port validator accepts zero and leading zeros within the five-digit bound. A recorded zero remains zero. Signs, fractions, exponents, Unicode digits and trailing characters fail. HTTP status uses the Nginx validator. Protocol uses the UFW validator, which recognizes ASCII names case-insensitively and returns uppercase names. Port numbers and numeric protocol identifiers supply no protocol evidence.

### Translation boundaries

- Proposed firewall translations are `ALLOW`, `ACCEPT` and `PERMIT` to `allow`, and `BLOCK` and `DENY` to `block`. The declarative firewall example already uses `PERMIT` and `DENY`. Withhold `DROP` and `REJECT` because their effects can differ and this vocabulary lacks separate approved translations. One unsupported observation vetoes that field.
- Proposed authentication translations are `SUCCESS` and `ACCEPTED` to `success`, and `FAILURE` and `FAILED` to `failure`. Vendor-specific pairs such as `OK` and `BAD` require a reviewed definition. Both vocabularies ignore ASCII case.
- Generic `PORT`, `peer`, `remote`, `host`, `address`, `ip`, `RESULT`, `OUTCOME`, `STATUS`, `CODE` and `RESPONSE` remain unresolved even beside an explicit field. HTTP codes cannot imply authentication outcomes. The mapper assigns no event category.

### Timestamp decisions

The timestamp candidate always targets `original_timestamp`. The same input may also support the derived event field `normalized_timestamp`. The boolean `evidence.normalized_timestamp_eligible` is true only when every distinct body identifies an instant. This avoids a second candidate for the same input. No UTC value is produced during review.

- Fingerprint v1 recognizes ISO date and time with seconds, optional fractional seconds up to nine digits and an optional offset, plus bracketed combined-log times with numeric offsets. Shared normalization checks the calendar, offset and representable UTC range. Existing microsecond precision limits still apply.
- `Z` contributes to `explicit_utc`. Numeric offsets including positive zero contribute to `explicit_offset`. Negative zero (`-00:00` or `-0000`) contributes to `unknown_local_offset`. LogBridge recognizes the UTC instant while warning that the originating local offset is unknown.
- A valid offset-less date and time contributes to `without_timezone`. It supports the original field alone. A single such sample prevents group-wide UTC eligibility.
- Yearless Syslog shapes contribute to `missing_year`. Withhold the suggestion because calendar validity cannot be established. Invalid dates, clocks, offsets and UTC overflow contribute to `invalid_timestamp`. Dates alone, quoted key-value tokens and bare numeric timestamps without explicit units fail the shape check. For explicit Unix units see [the conversion rules](parser-definitions.md#unix-time).

## Reason precedence and collisions

The first applicable reason wins. Group-wide failures appear in `warnings` and apply to available aligned positions. If alignment is unavailable, both arrays stay empty.

1. Respect Stage 3 `insufficient_evidence`, `conflicting_layouts` and `ambiguous_layout`. Insufficient bodies, an unknown status or inconsistent support totals give `insufficient_evidence`.
2. Invalid positions, repeated exact keys, inconsistent delimiters and invalid key-value layouts give `ambiguous_layout`. A delimited layout gives `unlabeled_position`. Missing or inconsistent key-support tables give `insufficient_evidence`.
3. A bare position gives `unlabeled_position`. Partial field or key support gives `insufficient_evidence`.
4. Contradictory labels give `conflicting_label`. Whole components separated by `_`, `.` or `-` can veto opposing endpoint labels such as `SRC_DST_PORT` and `SPT_DPT`, or HTTP and authentication labels together. Components never authorize a mapping. Generic labels give `ambiguous_role`. Remaining unapproved keys give `unsupported_key`.
5. Missing or internally inconsistent required counts give `insufficient_evidence`. An incompatible shape or incomplete validation success gives `incompatible_type`. No majority vote is used.
6. Count fully eligible claims per target in a second pass. Withhold **all** competitors with `target_collision` and name the `contested_target`. This includes case variants at separate positions. Different spellings that normalize to the exact same approved key are all withheld even if one value is invalid. Otherwise an incompatible alias retains its own reason and does not compete. For example, a consistently valid `DPT` can qualify alongside invalid `DST_PORT`. Unrelated targets remain eligible.

## Version 2 JSON examples

These two decision objects come from the web and ambiguous groups of the synthetic walkthrough. The CLI writes the entire group report on one line with `--json`.

```json
[
  {
    "position": 2,
    "support": 2,
    "key": "EVENT_TIME",
    "evidence": {
      "explicit_utc": 1,
      "explicit_offset": 1,
      "unknown_local_offset": 0,
      "without_timezone": 0,
      "missing_year": 0,
      "invalid_timestamp": 0,
      "normalized_timestamp_eligible": true
    },
    "target": "original_timestamp",
    "types": {
      "timestamp": 2
    },
    "rationale": "Explicit time label with valid calendar dates and times. Every sample identifies a UTC instant."
  },
  {
    "position": 2,
    "support": 2,
    "key": "PROTO",
    "evidence": {
      "recognized_protocol": 1
    },
    "reason": "incompatible_type",
    "rationale": "At least one value is outside the supported protocol vocabulary."
  }
]
```

## Privacy, evaluation and limits

Only original keys, positions, aggregate validation evidence, type counts and controlled decision text reach the mapper output. It excludes values, raw messages, observed addresses, credentials in values, provenance, filenames and free-form warnings. Human output escapes controls and JSON uses standard escapes. Keys may reveal sensitive naming conventions. The separate Stage 3 report can contain short stable literals.

The [Stage 4A labels](../datasets/samples/candidate-mapping.json) and [Stage 4B labels](../datasets/samples/advanced-mapping.json) are independent synthetic benchmarks. Run them with `python -m pytest -qs tests/test_candidate_benchmark.py tests/test_advanced_mapping.py::test_advanced_benchmark`. Precision is correct targets divided by suggestions, recall is correct targets divided by expected positive fields, and coverage is suggestions divided by all decisions. A zero denominator yields JSON null. A wrong target counts as wrong, a withheld expected target counts as missed, and correct abstentions must also match the labeled reason.

Synthetic scores cannot establish real-world accuracy. Labels can mislead, distinct bodies can share a sender, and retention can evict evidence. Fingerprinting may split different value shapes into separate groups. The benchmark also exercises mixed shapes directly. Review against representative samples before writing a definition. Suggestions never alter stored events, digests, provenance or parser selection.

## Reviewing suggestions in Parser Studio

The [Parser Studio inspector](unknown-records.md#parser-studio-and-the-discovery-api) shows decisions in position order. It takes the Stage 4B response and adds the observed type counts to unresolved entries from the same aligned analysis. The browser presents the supplied target, support, aggregate validation evidence and rationale. It labels collisions and contradictory roles as **Conflicting**, incomplete support as **Insufficient evidence**, other abstentions as **Unresolved** and accepted candidates as **Suggested**. A contested target identifies the disputed role only.

The time indicator comes from `normalized_timestamp_eligible`. The support denominator is the distinct body count, independent of the number of retained copies. The editor keeps these automatic suggestions separate from user decisions. Review is advisory and cannot activate a parser.

## Validating a draft

[Open the synthetic walkthrough](../README.md#edit-and-validate-field-mappings). Editing requires an inferred layout with at least two distinct, aligned record bodies. The editor supports the nine targets in the table above. Suggestions can be accepted, overridden or explicitly rejected. An unresolved position starts blank and requires an individual choice. A rejected field stays unmapped during bulk acceptance until reset or reassigned.

The server runs the analyzer with mapping evidence on one fresh retained snapshot. It recalculates suggestions and checks the chosen targets using the same value validators. A manual decision can provide the role of a generic key or unlabeled position. For example, a reviewed `peer` column may map to `source_ip` when all distinct observations are IP addresses. A valid result establishes compatibility with the retained observations only. It cannot prove the direction, business meaning or behavior on future records.

### Request

Read `GET /api/v1/unknown/groups/{group_id}/suggestions` for `revision`, `targets`, `suggested` and `unresolved`. Send **every position exactly once**, including untouched and rejected fields, to `POST /api/v1/unknown/groups/{group_id}/validate-mappings`. The following is an illustrative two-field body. Use the actual revision returned for that group.

```json
{
  "revision": "b3817a447b6b5b3351b594739566b501c7cb4e4172c231011a2807467dfc3243",
  "mappings": [
    {"position": 0, "key": "peer", "target": "source_ip"},
    {"position": 1, "key": "code", "target": null}
  ]
}
```

- Supply the exact original key or `null` for a positional input. Positions start at zero. Use `target: null` for any unassigned row. The browser distinguishes an untouched row from a rejection for bulk actions.
- Send uncompressed UTF-8 `application/json` from the same origin with `X-LogBridge-CSRF` from `GET /api/v1/imports/csrf`. The same local Host and Origin checks apply as for import. The streamed request limit is 16 KiB or the configured upload limit, whichever is smaller. Up to 64 rows are allowed.
- The endpoint rejects query arguments, duplicate JSON properties, extra fields, supplied evidence or decisions, missing or changed sources and unknown targets with HTTP 422. A stale revision returns 409 and an evicted group returns 404. The revision covers ordered sample IDs as described in the [discovery API](unknown-records.md#parser-studio-and-the-discovery-api).

### Response

HTTP 200 returns `group_id`, `revision`, `valid`, `errors`, `warnings` and `fields` in source order. Each row includes `position`, `key`, `target`, `suggested_target`, `decision` (accepted, manual, overridden or unmapped), `errors` and `warnings`. A decision describes the assignment independently of whether it passes. Issues have a controlled `code` and `message`. The summary adds `position`, with `null` for draft-wide issues. No values or records are returned.

At least one target is required for a valid draft. Every duplicate claim receives a blocking error, as does any incompatible assignment. A missing time zone permits `original_timestamp` with a warning and prevents UTC normalization for that observation. An explicit negative zero offset warns that the original local offset is unknown. An invalid calendar value or missing year blocks the timestamp assignment.

The browser waits 400 ms after an edit before checking a nonempty draft. It cancels obsolete requests and clears old results when choices change. The manual validation button rechecks the snapshot immediately. Drafts stay in page memory and are discarded on leaving, including after successful validation. No raw samples are needed by the editor. Nothing is written to browser storage, URLs, SQLite, parser definitions or the registry.

After a successful mapping check, [configure a parser draft](parser-generation.md). Generation and testing each repeat validation against the current retained revision. A compatible assignment may still require an unsupported version 1 conversion.

## Confirmed positional labels

[Studio column review](parser-generation.md#review-native-columns) passes decoded cell evidence and separately confirmed names to the same mapping rules. Use the exact confirmed name as the assignment key or null for numbered positions. Spaces are supported in confirmed labels. The key-value tokenizer still interprets spaces as field separators. Quoted CSV cells are evaluated after decoding. Each distinct body contributes one observation, including empty cells. A missing or incompatible value prevents a required assignment. Unlabeled positions never supply direction. Manual decisions and automatic proposals remain distinct in validation results.

## Whole-name rules

The expanded vocabulary applies only when mapping evidence is requested. [Alias definitions](../src/logbridge/field_aliases.py) operate on ASCII names up to 64 characters. Check the whole known spelling first. Otherwise split camelCase and acronym boundaries and compare individual hyphens and spaces as underscores. Repeated separators stay distinct. Dotted names require an exact approved path. There is no suffix search, arbitrary path flattening, or Unicode lookalike folding. Abbreviated hyphenated `auth-` labels remain unapproved. The full `authenticationResult` spelling is supported. Preserve the original `key` alongside the comparison `alias`. The `basis` distinguishes a record key from a confirmed header. Manual choices stay separate in the validation result.

| Additional names or context | Decision |
|---|---|
| `srcaddr`, `src_addr`, `src_address`, `source_address`, `ip_src`, `srcip` and their `dst` or `destination` counterparts | Explicit endpoint labels require valid IPs. No direction from address appearance. |
| `srcport`, `dstport`, `source.port`, `destination.port`, `source.ip`, `destination.ip` | Require exact address or port compatibility. NAT and packet-prefixed labels are outside this vocabulary. |
| `transport_protocol`, `network_transport`, `network.transport` | Require the existing named protocol vocabulary. Numeric protocol IDs are unsupported. |
| `http_response_status_code`, `http.response.status_code`, `authentication_result` | Require the specific HTTP or authentication context and supported values. Generic status, result, outcome and ECS `event.outcome` do not establish authentication. |
| `firewallAction`, `firewall-action` | Explicit firewall action. The allowed translations are unchanged. |
| `unix_seconds`, `epoch_seconds`, `timestamp_seconds`, `unix_ms`, `unix_milliseconds`, `epoch_milliseconds`, `timestamp_ms`, `timestamp_milliseconds` | Require representable [Unix time](parser-definitions.md#unix-time) in that unit. Report `timestamp_unit`, `valid_epoch` and eligibility. |

These are reviewed conventions. [AWS flow fields](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html) distinguish interface and packet addresses. The generic aliases refer to the recorded flow endpoints and cannot recover pre-NAT identity. ECS distinguishes [source](https://www.elastic.co/docs/reference/ecs/ecs-source), [destination](https://www.elastic.co/docs/reference/ecs/ecs-destination), [transport](https://www.elastic.co/docs/reference/ecs/ecs-network), [HTTP status](https://www.elastic.co/docs/reference/ecs/ecs-http) and [event outcome](https://www.elastic.co/docs/reference/ecs/ecs-event). A generic address can be a domain or socket path. Only IP-shaped observations qualify for the address aliases. [CommonSecurityLog](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog) also uses compact endpoint names. These sources do not establish a universal vocabulary.

### Zeek connection evidence

Require typed tab-separated declarations, exact `#path` of `conn`, `proto` of type `enum`, both `id.orig_h` and `id.resp_h` of type `addr`, and `id.orig_p` and `id.resp_p` of type `port`. Check each value. The [Zeek connection orientation](https://docs.zeek.org/en/current/reference/logs/conn.html) describes the initiating flow. Map originator to source and responder to destination within that convention. It does not establish the direction of every packet, authentication or a permanent client role. Require TCP or UDP on every observation for the two port suggestions. Plain dotted names and untyped declarations are insufficient.

Only an explicit `zeek_time` confirmation with that metadata and `ts` declared as `time` selects [Zeek Unix seconds](https://docs.zeek.org/en/current/tutorial/logs.html#zeek-log-formats). A timestamp-looking number alone cannot authorize that interpretation. The normalizer preserves the source text and uses no machine clock or local time zone.

## Optional evidence

Use `unknown analyze GROUP_ID --variants --db PATH --json` or `GET /api/v1/unknown/groups/{group_id}/variants`. Each unambiguous key-value family's `optional_mappings` contains original key, alias, total distinct bodies, present, missing, empty, compatible count and either target or refusal reason. Compatibility is null for unrecognized labels. Empty is a subset of present. A candidate needs at least two distinct bodies with nonempty observations, all nonempty values compatible, an explicit approved name and no other claim to the target. The family withholds competing names even when they never co-occur. Conflicting or indirectly connected layouts are excluded. Unnamed trailing cells do not authorize roles.

The Studio mapping view shows single-group evidence separately from family counts. Family-only keys have no assignment position in the selected group. Open a group that contains the field to review it. Bulk acceptance skips observed optional keys. Studio rebuilds the comparison on generation, testing and approval. A selected v1 optional key must remain optional and cannot be a required detection literal. Approval still requires a passing detector test against other groups. The existing fixed-width schema v2 continues to require every mapped cell. The comparison limit and evictions can hide absence. Check the source specification before approving any requirement.
