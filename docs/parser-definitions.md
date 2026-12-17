# Declarative parser definitions

LogBridge v0.5.0.dev0 executes locally approved JSON definitions. Each definition classifies one log format and maps observed values to the existing event model. Select a definition only after reviewing its field meanings and checking representative records.

## Version 1

A definition is a UTF-8 JSON object with these required keys. Key and value matching is case-sensitive.

| Key | Value |
| --- | --- |
| `schema_version` | JSON integer `1` |
| `parser_id` | Up to 64 lowercase ASCII letters, digits, hyphens, or underscores, starting with a lowercase letter |
| `version` | Nonblank parser revision string, up to 64 characters |
| `name`, `description` | Display text up to 128 and 1024 characters respectively |
| `detect` | Required literal `prefix` and optional `contains` array of up to eight literals. Each literal can contain up to 128 characters. All conditions must match. |
| `extract` | A `delimited` or `key_value` extraction object |
| `event` | Explicit `category`, `event_type`, and `source_type` strings, each up to 128 characters |
| `mappings` | Array of up to 64 source-to-target mappings |

JSON object keys must be unique. LogBridge rejects unsupported keys and schema versions, duplicate parser IDs, and the reserved IDs `auto`, `ufw`, `ssh`, and `nginx`.

### Extraction

- `{"kind":"delimited","delimiter":"|","fields":["marker","verdict","client"]}` maps positions to the listed source names, starting at position zero. Include an empty slot if a middle field is absent. Additional positions are preserved in `unmapped_tokens`.
- `{"kind":"key_value","separator":" ","assignment":"="}` splits literal tokens and uses the first assignment separator in each token. For example, `path=/auth?a=b` preserves `/auth?a=b`. Bare tokens are preserved in `unmapped_tokens`. Repeated keys retain all their values until mapping, where they are treated as ambiguous.

Separators are literal strings of one to 16 characters. A key-value separator and assignment string must be distinct and neither can contain the other. Source names declared in the definition start with an ASCII letter or underscore and may include ASCII letters, digits, underscores, periods, and hyphens, up to 64 characters. The detection prefix remains part of the record during extraction. Quoting, escaping, and multiline formats require a separate parser.

### Field mappings

Each mapping requires `source`, `target`, and `type`. `required` defaults to `false`. A definition can map each source and each target at most once. Delimited mappings must refer to declared positions.

| Type | Supported targets and conversion |
| --- | --- |
| `ip`, `ipv4`, `ipv6` | `source_ip`, `destination_ip`. `ip` accepts either family. |
| `port` | `source_port`, `destination_port`. ASCII integer from 0 to 65535. |
| `integer` | `http_status` from 100 to 599 or `response_body_bytes` from 0 to 2⁶³ − 1. ASCII decimal digits with an optional sign. |
| `timestamp` | Virtual target `timestamp`. Retains the original ISO date and time and converts it to UTC when an offset is present. A valid timestamp without an offset retains its original text and produces a warning, including when the source field is required. |
| `boolean` | `invalid_user`. Accepts the exact strings `true` and `false` after value mapping. |
| `string`, `enum` | `network_protocol`, `action`, `outcome`, `input_interface`, `output_interface`, `username`, `auth_method`, `http_method`, `request_target`, `http_version`, `referer`, `user_agent`. |

`values` optionally maps exact source strings to strings for `string`, `enum`, and `boolean` types. Values without an entry pass through unchanged. An `enum` also requires an `allowed` array and checks the value after applying `values`. Both lists of allowed values and value mapping objects can contain up to 128 entries with strings of up to 256 characters.

For example, this firewall field maps two vendor verdicts to existing event actions.

```json
{
  "source": "verdict",
  "target": "action",
  "type": "enum",
  "required": true,
  "values": {"DENY": "block", "PERMIT": "allow"},
  "allowed": ["block", "allow"]
}
```

A missing, empty, repeated, or invalid required source value rejects the record. An absent or blank optional field leaves its target unknown. Invalid and repeated optional values stay in `unmapped_fields` and produce warnings. Unknown fields, including addresses with unspecified roles, stay unmapped. For example, a gateway field named `peer` will leave both `source_ip` and `destination_ip` unset unless a definition explicitly assigns a role. The stored `raw_log` retains the original text and line ending, and the event records the selected parser ID and revision.

## Approval and resource limits

- Use `--parser-dir` for file-based definitions. Put reviewed definitions in regular `.json` files directly in that directory. The CLI loads them once at startup. It rejects symlinked definition files, scans at most 256 directory entries, and loads up to 64 definitions.
- Each definition and declaratively parsed record is limited to 64 KiB of UTF-8. Each extraction processes up to 64 positions or tokens. The existing UDP and TCP collectors apply their own smaller default payload limit of 8 KiB.
- Definitions can specify literals, typed field mappings, and fixed event classification. Regular-expression patterns, code, expressions, templates, and external data lookups are outside this format.
- An explicitly selected custom parser still requires its detection conditions to match. Automatic detection rejects a record if multiple enabled parsers match and names those parsers in the diagnostic.
- The browser Import page offers built-ins and active registered versions. The Parsers page separates built-ins from approved versions and shows their activation state. Custom records already stored by the CLI are visible through ordinary searches and the event inspector.

The repository includes complete definitions, synthetic inputs, and expected normalized fields. [Synthetic examples](../datasets/samples/declarative) · [CLI examples](../README.md#use-custom-parser-definitions)

## Discovery and approved definitions

With `--parser auto --retain-unknown --db`, the CLI considers every enabled detector before retaining a sample. A definition whose conditions match owns its parsing errors. A failed required mapping or overlapping definitions cannot turn a known format into a discovery sample. Enabling a definition affects later inputs only. Existing samples keep their original raw bytes, digests and observation history, subject to normal retention limits. [Unknown record policy](unknown-records.md)

Use [read-only structural analysis](unknown-records.md#analyze-one-group) to compare retained examples. Reported positions and value shapes describe the samples only. For example, an observed `ipv4` value leaves the source and destination roles unresolved. Analysis neither creates nor loads a definition.

[Parser Studio draft validation](candidate-mapping.md#validating-a-draft) checks selected roles against retained samples. A mapping draft alone lacks parser identity, event metadata and detection rules. [Generate and test a version 1 definition](parser-generation.md) after supplying those settings. Downloading a definition leaves it inactive. [Registering a tested version](registry.md) saves an immutable copy in SQLite. File-based parser loading remains explicit. When a database is selected, [active registered versions](registry.md#activation-and-version-management) join the available parsers. Duplicate IDs block loading. Multiple detector matches in automatic mode reject that record as ambiguous.
