# Unknown records and structural groups

LogBridge 0.5.0.dev0 can keep a bounded collection of examples for investigating unfamiliar log formats. Enable it independently on each file or Syslog writer with `--retain-unknown`, automatic parser selection and a SQLite database. See the [firewall walkthrough](../README.md#retain-and-inspect-unknown-records).

## Eligibility and diagnostics

The registry checks built-ins, active versions from the selected SQLite database and definitions explicitly loaded through `--parser-dir`. A failed registry reload cannot create discovery samples. Only the zero-match path can signal `UnrecognizedFormat` to the file reader or shared collector writer. Eligibility comes from that explicit result. It never depends on a parser's error message.

| Input or decision | Result |
| --- | --- |
| One detector matches and parsing succeeds | Save the normalized event, including any warnings, through the existing event writer. |
| One detector matches and parsing fails | Report the parser failure. Missing required fields in a matched declarative format belong here. |
| More than one detector matches | Report the ambiguous match. |
| No detector matches, but a known partial layout is recognizable | Preserve the existing diagnostic and exclude the record from discovery. |
| Valid text with no match or known partial layout | With retention enabled, record an observation and apply the limits. |
| Empty or whitespace-only text, invalid UTF-8, embedded line breaks, binary controls, oversized input or invalid transport framing | Exclude the input from discovery. |

The SSH guard checks the supported program tag and the start of an accepted or failed password or public-key attempt. The Nginx guard checks the combined access prefix through a local timestamp and opening request quote. These conservative checks run after all detectors miss. They can exclude a different access format with the same prefix. A record too damaged to recognize can still resemble an unfamiliar format. Unsupported service notices may also qualify. Detection conditions on a custom definition must match as written.

All CLI file parsers accept up to 65,536 bytes per record including LF or CRLF. The reader drains a longer line in bounded pieces, reports one error and continues at the next line. Collectors apply the existing frame and payload limits first, 8 KiB by default. Discovery accepts tabs and one optional LF or CRLF terminator. Other C0 controls, DEL, C1 controls and Unicode line and paragraph separators are excluded.

File parsing still reports line-numbered errors on stderr and exits 1 for rejected lines. Stdout contains only normalized events. Collectors count unknowns as rejected even when retained. Drops, invalid frames and invalid encodings keep their existing handling. An unknown-store write failure rolls back the observation and stops the writer with a storage error. Earlier commits survive. Collector session statistics are still checkpointed separately.

## Fingerprint v1

The input to the fingerprint is the original UTF-8 record with one terminal LF or CRLF removed. File name, parser directory, transport, session and observation time do not participate. A Syslog priority prefix, if present, remains part of the original record.

1. Scan left to right, preserving token order and the literal separators pipe, comma, semicolon, tab and ASCII space. A run of spaces counts as one space. Adjacent delimiters retain empty positions.
2. Recognize a case-sensitive key immediately followed by `=` at a field boundary. Keys start with an ASCII letter or underscore and use up to 64 ASCII letters, digits, underscores, periods or hyphens. Preserve the key in the structure and classify the value separately.
3. Recognize timestamp shapes at value boundaries. Supported shapes include ISO date and time with seconds, optional fractional seconds of one to nine digits and optional offset, traditional `Dec  5 10:35:00` timestamps, and bracketed `[05/Dec/2026:16:04:56 +0530]` timestamps. Calendar validity and the meaning of a timestamp are outside this step.
4. Treat single- and double-quoted values as opaque tokens. Preserve the quote style, skip backslash-escaped characters and distinguish an unclosed quote. For unquoted values, classify IP literals of up to 64 characters with Python's `ipaddress`, signed decimal numbers including exponents, and other text. IPv4 and IPv6 share the IP class.
5. Hash the compact ASCII JSON array `[1, ordered_tokens]` with SHA-256. The stable group ID is `v1-` followed by the full lowercase hex fingerprint. A change in the rules requires a new version.

For example, `peer=192.0.2.10 bytes=34` and `peer=2001:db8::2 bytes=71` have the same structure. Changing `peer` to `relay`, changing the order, or replacing the space with a pipe changes the structure. [Synthetic examples](../datasets/samples/unknown.txt)

This is a structural heuristic. Unrelated formats with identical layouts can merge. Optional fields, different value classes or unquoted text with different word counts can split one format across groups. Quoted contents are opaque and punctuation outside the separator set may be treated as text. Only fixed, built-in token patterns are used. Work and temporary storage are bounded by the record size. Grouping assigns no field roles, creates no parser definitions and performs no automatic reprocessing.

## Storage and eviction

Inspection, comparison, parser review and representative selection verify the SHA-256 of the full stored record before using its contents. A mismatch blocks use of that evidence. Studio returns HTTP 409 with `sample_integrity`. During representative eviction the observation and any pending deletions roll back together. Investigate the discrepancy using a [protected backup](../SECURITY.md#back-up-and-restore). Listing cached summaries or evicting by age does not verify every digest.

The optional writer adds three tables to the chosen SQLite file. Event payloads, event digests, transport rows and browser import tables remain independent.

- `unknown_groups` stores the fingerprint, version, stable ID, first and last UTC observation times and occurrence count. Times use the minimum and maximum observed values even when writers finish out of order.
- `unknown_samples` stores a unique sample ID, group ID, raw BLOB, SHA-256 of that exact BLOB, UTC observation time, input type and rejection reason. File samples record the original base filename and one-based physical line number. Collector samples record the observed sender IP and port, transport and session ID. These values describe receiver observations. Peers can be relays or spoofed. TCP framing bytes are excluded, while a counted payload's own ending and all UDP datagram bytes are preserved.
- `unknown_retention` stores database-wide observations, evicted group count and the capacity limits applied by the last retaining writer. Retained counts are computed from current sample rows. Every committed occurrence contributes one sample before eviction, so `evicted_samples` equals observations minus currently retained samples, including those lost with entire groups.

Each observation uses one `BEGIN IMMEDIATE` transaction for the group update, sample insert, eviction and counter update. SQLite serializes concurrent writers. Identical inputs count separately and have distinct sample IDs. The sample digest covers only the original bytes. A writer who can replace the bytes and digest can produce a matching pair. Event verification continues to operate on stored event JSON.

| Option | Default | Allowed |
| --- | ---: | ---: |
| `--unknown-max-groups` | 128 | 1–256 |
| `--unknown-samples-per-group` | 5 | 1–16 |

Both strategies keep the groups with the newest last observations. The default `--unknown-retention latest` keeps the newest samples in each group. Ties use ascending group ID or sample ID. Removing a group removes its samples. A returning structure gets the same ID and starts a new group count. Global totals persist. Lowering the limits trims the entire store at the next committed unknown observation. Use matching settings on concurrent writers because each applies its own limits.

### Representative retention

Pass `--unknown-retention representative` with `--retain-unknown` to `parse` or `collect`. The strategy is per writer. The database stores capacity limits only. Use the same options on all writers. Existing groups and observations stay in place until ordinary capacity enforcement applies.

1. Within the same write transaction, order the bounded window by descending UTC observation time, ascending raw SHA-256 and descending SQLite insertion row ID for identical ties. At most 16 existing rows and one incoming observation compete.
2. Prefer the newest example of each structural profile in that order. A profile distinguishes markers, key order, IPv4 and IPv6, integers and decimals, and empty positions where recognized. Separate v1 groups, including many optional layouts, already have separate sample budgets.
3. With at least three slots, next prefer the oldest remaining observation if its body adds diversity. Then fill with recent distinct bodies, then recent duplicate observations. Compare bodies without the terminal LF or CRLF. Preserve original bytes, IDs, digests and provenance of survivors. Each writer caches up to 256 value-free profiles keyed by group ID and body SHA-256 across interleaved windows, evicting the least recently used entry first. Each selection still reads current membership and ordering from SQLite. Cache eviction only causes recomputation. See the [retention comparison](evaluation/performance-optimization.md#representative-retention).
4. The incoming record can lose. Each committed observation still increments occurrences. Group evictions reset that group's history. For a current group, discarded samples equal occurrences minus retained rows. Duplicate counts describe **retained** copies only. No all-time distinct index is maintained.

This streaming policy cannot recover a past eviction or guarantee the first observation survives. A new variant can displace a rarer one when the number of profiles exceeds capacity. The [measured cost and trade-offs](evaluation/structural-groups.md) include additional work inside the writer transaction.

The defaults bound retained payloads to 40 MiB and the hard limits to 256 MiB. These figures exclude SQLite overhead, indexes, transient transaction space and other application tables. SQLite may reuse freed pages without shrinking the file. Eviction provides no secure erasure guarantee. Protect the database and backups as sensitive local data.

## Inspection

`logbridge unknown list --db events.sqlite3` returns group summaries, total current groups, retention counters and pagination. Raw log text, keys, filenames and peers stay out of the list. `logbridge unknown show GROUP_ID --db events.sqlite3` returns the group and a page of its samples with provenance, including the group's fingerprint version. The escaped JSON string `raw_record` round-trips to the original bytes by UTF-8 encoding the decoded string.

Both commands use a read-only SQLite snapshot, order groups by recency and samples by descending reception time then ID and accept `--limit` from 1 to 100 and a nonnegative `--offset`. The default page size is 100. A database without discovery tables lists zero groups without migration. Missing databases and missing group IDs exit 1. Invalid command options exit 2. Each invocation has its own snapshot, so pages can shift if collection continues between calls.

Unknowns are available through the inspection CLI and the local Parser Studio dashboard. Event search, normalized event statistics and browser imports remain independent.

## Analyze one group

```sh
logbridge unknown analyze GROUP_ID --db events.sqlite3 --json
```

Use the group ID from `unknown list`. Analysis is offline and uses the same read-only snapshot as `unknown show`. It reads the whole retained group, up to 16 records of 65,536 bytes each. It accepts no pagination arguments. The command prints one JSON object, indented by default and on one line with `--json`. It makes no schema changes and saves no analysis results.

### Evidence and support

- `occurrences` includes observations whose samples have since been evicted. Only `retained_samples` are available for analysis. Remove one final LF or CRLF and compare the remaining bodies exactly. Each distinct body contributes once, regardless of file name, transport, time or sample ID. `distinct_samples` and `duplicate_samples` describe that split.
- `delimiter_support` and `key_support` count distinct bodies containing each delimiter or key, once per body even when repeated. `layout_support` counts distinct bodies supporting the inferred layout and is zero when the layout is unresolved.
- Each aligned field has a zero-based `position`, an optional observed `key`, the number of distinct bodies providing that position in `support`, and counts by observed shape in `types`. Possible types are `ipv4`, `ipv6`, `timestamp`, `integer`, `number` (decimal or exponent), `text`, `quoted_text` and `empty`. Quotes remain opaque. Timestamp shapes carry no assertion of calendar validity. An IP address or integer supplies no evidence about endpoint roles or ports.
- `distinct_values` counts exact token spellings at that position. With at least two distinct bodies, `stable: true` means one spelling across all supporting bodies. `stable_literal` contains that spelling up to 64 characters, including any quotes. Longer literals use `literal_omitted: true`. Varying values, complete records, sample IDs and provenance stay out of the report. Treat keys and short literals as potentially sensitive.

### Layout decisions

The analyzer uses the v1 tokenizer and compares the ordered keys, position count and field separators across all distinct bodies. A simple delimited layout uses one repeated kind of separator from the v1 set. An ordered key-value layout uses `=` and allows one bare leading field such as `SYN-OBS`. A lone assignment can have a null field delimiter. Embedded separators inside recognized timestamps and quoted fields stay within their token.

| Status | Interpretation |
| --- | --- |
| `inferred` | At least two distinct bodies agree on a supported `key_value` or `delimited` layout. |
| `insufficient_evidence` | Fewer than two distinct bodies remain. A single readable body can show positions and types without any claim of stability. |
| `conflicting_layouts` | Bodies disagree about delimiters, positions or ordered keys. A majority cannot override a conflict. |
| `ambiguous_layout` | The layout is unresolved. Examples include free text, competing separators, repeated keys, unclosed quotes and mixed keyed and positional fields. |

The last three results return `layout: null` with warnings. An input beyond the 64-position analysis limit contributes no partial field or separator observations and prevents inference. A report, including an inconclusive one, exits 0. Missing groups or databases and unsupported fingerprint versions exit 1. Invalid usage exits 2.

Support describes only the retained examples. It cannot prove a format rule or establish that the records came from independent devices. This command does not verify digests, assign semantic fields, generate definitions, activate parsers or change group membership. [Try the synthetic example](../README.md#analyze-an-unknown-group)

## Optional validation evidence

`unknown suggest` requests `analyze_group(path, group_id, mapping_evidence=True)` once. For synthetic records use `analyze_samples(records, mapping_evidence=True)`. Both select internal evidence version 1. Default single-group analysis without `--columns` or `--variants` keeps the original Stage 3 contract. No new SQLite tables, indexes, stored columns or fingerprint changes are involved.

For aligned positions supported by at least two distinct bodies, the extension replaces the literal annotations with a `validation` object. It counts evidence over the same tokenized columns and preserves key, position, field support, type counts, distinct-value count and stability. Each distinct body contributes once. Repeated values in different bodies count independently. A record can support several checks, for example a three-digit integer can pass both the HTTP and port checks. A count alone cannot select a target.

- Integer tokens contribute to `valid_port` and `valid_http_status` through the shared lexical and range validators.
- Unquoted ASCII text contributes to `recognized_protocol`, `recognized_action` or `recognized_authentication` using the documented vocabularies.
- Timestamp tokens each contribute to one bucket. `explicit_utc`, `explicit_offset` and `unknown_local_offset` identify instants. `without_timezone` identifies calendar-valid local times. `missing_year` and `invalid_timestamp` prevent suggestions. Other shapes stay in their original type counts.

The extension is computed in memory within the existing sample and field limits. It performs no second tokenization, database read or semantic assignment. [Candidate mapping](candidate-mapping.md) describes how the CLI selects relevant counts and reports a decision.

## Parser Studio and the discovery API

[Open the synthetic walkthrough](../README.md#explore-unknown-groups-in-parser-studio). The dashboard requests the server-selected database over loopback. The discovery GET routes use read-only SQLite snapshots, parameterized queries and responses marked `Cache-Control: no-store`. They inherit the application's local Host policy. The server exposes no cross-origin permissions. Use this service only on a trusted workstation. A local process with API access can request samples directly.

| Path under `/api/v1/unknown/groups` | Result |
| --- | --- |
| Base path | Most recently observed groups, newest first, with group ID as the tie-breaker. Search `q` matches a case-insensitive literal ID fragment of up to 80 ASCII letters, digits and hyphens. Default `limit=10`, maximum 20. |
| `/{group_id}` | Group metadata, full ID, counts, delimiter, analysis status, warnings and sample revision |
| `/{group_id}/analysis` | Structure, support, ordered positions, keys, value types, stability and warnings. Short stable literals are omitted even when available in the CLI. |
| `/{group_id}/suggestions` | [Mapping version 2](candidate-mapping.md), plus the sample revision, allowed targets and observed types on unresolved positions |
| `/{group_id}/variants` | Aggregate structural comparison and local retention counts. No marker values or record text. |
| `/{group_id}/samples` | Original text, SHA-256, reception time and file or observed peer metadata. Default `limit=3`, maximum 4. |

The table lists GET requests. The separate [draft validation endpoint](candidate-mapping.md#validating-a-draft) accepts `POST /api/v1/unknown/groups/{group_id}/validate-mappings`. It requires the current revision, same-origin verification and a CSRF token. It never stores draft choices or returns sample text.

Both paginated routes accept a nonnegative `offset` starting at zero. The list's `total` counts filtered matches. `group_count` and `retention` always cover the entire database. Observations and evictions are cumulative. Evicted samples include those lost with evicted groups. The list shows up to three observed key names per group. An existing database without discovery tables returns an empty list without a migration. A missing or unavailable database returns 503, an absent group returns 404, and invalid arguments return 422.

The first list request analyzes only the requested page. An app-local cache holds at most 256 compact summaries including key previews, keyed by the SHA-256 of the ordered retained sample IDs. A repeat listing checks IDs and can skip both payload loading and analysis for unchanged groups. No raw text or stable values enter this cache. Each group contributes at most 16 samples. Only the structural comparison reads across groups during inspection. The database never stores these derived reports.

Send the overview's `revision` on a subsequent group request to require the same retained IDs. The dashboard does this for analysis, structural comparison, suggestions and every page of raw samples. A replacement or eviction returns 409 when the group remains but its samples have changed. Refresh to inspect the latest group. A removed group requires returning to the list. The revision detects membership changes under normal retention operations. It does not authenticate stored content or detect in-place tampering with an unchanged sample ID.

The Samples section starts hidden on every visit. Only an explicit reveal fetches text. The browser clears rendered samples when hidden or when the inspector changes section. Records never enter address-bar parameters or browser storage. Key names and screen captures can still be sensitive. No new collection, parser registration or event writes occur during inspection.

[Generation and testing](parser-generation.md#local-api) use protected `POST /generate-parser` and `POST /test-parser` under the group path. The suggestions response includes structural detection options. Testing deliberately reveals raw content only when a specific preview index is requested. It reads one representative from up to 32 other groups for overlap checks without returning their contents.

## Historical samples

[Reprocess samples](reprocessing.md) operates only on currently retained IDs. It checks the original byte digests separately from the discovery revision. Successful derivation preserves all observations and retention counters. Subsequent eviction leaves committed batch history and original source metadata available for inspection.

## Native column analysis

Run `logbridge unknown analyze GROUP_ID --db events.sqlite3 --columns --json` or open **Columns** in Parser Studio. The group analysis API includes this projection under `native`. Ordinary CLI analysis and the v1 fingerprint and group identity stay unchanged.

Try comma, tab and pipe independently across up to 16 retained samples. Count each distinct body once after removing a single line ending. Each strict candidate must decode at a constant width of 2–64 cells. The report gives the delimiter, width, positions, type counts, empty counts, sample support and number of rows made entirely of distinct header-shaped labels. Those rows remain in the evidence. No first row is automatically interpreted as a header. The projection exposes neither cell values nor possible header text.

A single consistent interpretation needs two distinct bodies. Multiple candidates require an explicit selection. Failed dialects report quoting or width problems, including width frequencies for conflicts. A v1 group can split one real table across several fingerprints, especially when a value changes types. Column analysis stays within the selected group. [Confirm a positional schema](parser-generation.md#review-native-columns) against separate source documentation.

## Structural comparison v1

Use `unknown analyze GROUP_ID --variants` or open **Structure** in Parser Studio. The optional `--columns` interpretation remains a separate command mode. The new report describes the families represented in the selected group. A family can span fingerprints or cover just part of one. Family membership is computed from a single snapshot and can change as evidence changes. No family becomes a stored group, source identity, mapping, detection rule, parser or reprocessing input.

- Key-value records must have one separator and unique case-sensitive keys. For cross-fingerprint links, a matching leading marker requires at least two shared keys covering at least half the larger set. Without a marker, require three shared keys covering at least three quarters of the union. Key order does not control membership.
- A single strict CSV, TSV or pipe interpretation can align by zero-based position. Cross-fingerprint links require the same separator and an identical uppercase leading tag of 2–32 characters (letters, digits, hyphen or underscore, starting with a letter), at least three columns on both sides and a width difference of at most two. Only suffix extension is considered. A tag can itself be a data value. Insertions of same-type cells in the middle can be indistinguishable from trailing additions. Unmarked rows stay within v1, even when widths and types match elsewhere.
- For recognized traditional Syslog and JVM-style prefixes, compare emitter or parenthesized module, severity where applicable, and an initial alphabetic message token when available. The thread form includes the logging location. These private markers can separate records within a fingerprint. They can fragment one template when an initial word or location varies. The 1,024-character prefix bound and fixed grammars leave other prose opaque.
- Require direct agreement throughout a neighborhood. If A resembles B and B resembles C but A and C disagree, keep them separate. Reject combinations with more than 64 fields or incompatible nonempty types. IPv4 and IPv6 share a domain, as do integer and decimal numbers. An empty value supplies presence evidence only. No majority vote resolves a conflict. One distinct body cannot establish stability.
- For every family, count each retained body once. `present` includes empty values, `missing` counts absent keys or trailing positions, and `presence_ratio` is present divided by distinct bodies in that family. `always_present` describes observations only. A shared pair in reverse order flags unstable order. The report includes observed types, support, conflicting fields and per-variant key order or column types. Field names remain potentially sensitive.
- Bound the comparison to 4,096 retained rows, at most 4 MiB of other groups' bytes, and 256 different profiles. If any limit is exceeded, return only the selected group with `local_only=true`. A partial neighborhood could hide conflicts. The selected group's revision protects the same evidence used for drafts. Related groups are read afresh and excluded from that revision. Any effect on a generated definition changes its digest and requires another review. Refresh to compare again.

Named families include [optional mapping evidence](candidate-mapping.md#optional-evidence) with distinct support and separate compatible, empty and missing counts. Optional fields are excluded from bulk acceptance. Draft generation repeats the bounded comparison to guard against turning a selected optional key into a requirement. The secondary comparison never changes the original single-group layout verdict. See the [synthetic walkthrough](../README.md#compare-structural-variants) and [comparative results](evaluation/structural-groups.md).
