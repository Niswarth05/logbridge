# Parser Studio and discovery recipes

Run from the repository root after [installation](quickstart.md) with the virtual environment active. Use the API extra for browser examples. Use a new database for each independent exercise.

## Retain and inspect unknown records

Use `--retain-unknown` with automatic detection and SQLite to investigate unfamiliar formats. The option is off by default. Only bounded, single-record UTF-8 text with no matching parser is eligible. Ambiguous matches, recognized malformed records, invalid frames, invalid text and oversized records stay out of discovery storage.

Try the synthetic firewall sample twice before enabling its definition. Run these commands in an interactive shell. Each of the first two parses reports `unrecognized format` on line 1, emits no event and exits `1`.

```sh
db=$(mktemp -d)/discovery.sqlite3
fixture=datasets/samples/declarative/firewall.txt
logbridge parse "$fixture" --parser auto --db "$db" --retain-unknown
logbridge parse "$fixture" --parser auto --db "$db" --retain-unknown
logbridge unknown list --db "$db" --limit 10
group_id=$(logbridge unknown list --db "$db" | python -c 'import json,sys; print(json.load(sys.stdin)["groups"][0]["group_id"])')
logbridge unknown show "$group_id" --db "$db" --limit 1 --offset 0
```

The list shows one group with two occurrences and two retained samples. It omits raw records. **Show reveals the saved text and provenance**, which may contain sensitive data. Both commands are read-only and return a single JSON object. Use `--limit` (1–100, default 100) and `--offset` (default 0) to page through groups or samples.

Now enable the approved definition and parse the same file again. The new event is searchable and verifiable. Both previous samples remain unchanged.

```sh
logbridge parse "$fixture" --parser auto --parser-dir datasets/samples/declarative/definitions --db "$db" --retain-unknown
logbridge search --db "$db" --parser lab-firewall --action block
event_id=$(logbridge search --db "$db" --parser lab-firewall | python -c 'import json,sys; print(json.load(sys.stdin)["event_id"])')
logbridge verify "$event_id" --db "$db"
logbridge unknown list --db "$db"
```

Collectors can share the same unknown groups. Run each command in a separate terminal with the same database path.

```sh
logbridge collect --transport udp --parser auto --db events.sqlite3 --retain-unknown
logbridge collect --transport tcp --parser auto --db events.sqlite3 --retain-unknown
```

Retained messages still count as rejected. The default policy keeps the 128 most recently observed groups and five newest samples per group. Set `--unknown-max-groups` (1–256) and `--unknown-samples-per-group` (1–16) on each writer to change these limits. The list's `retention` object accounts for evicted groups and samples. Collectors keep their 8 KiB default payload limit.

Groups describe structure only. Browser imports, event search and event statistics continue to operate on normalized events. Parser Studio reads retained evidence separately. See [fingerprint rules, storage guarantees and limitations](unknown-records.md) and the [synthetic grouping fixture](../datasets/samples/unknown.txt).

### Compare structural variants

Use `--unknown-retention representative` on each opted-in file or collector writer to favor distinct structures and bodies within the same limits. The default remains `latest`. This synthetic file has seven intentional rejections. Use a new temporary database to isolate the example.

```sh
db="$(mktemp -d)/variants.sqlite3"
logbridge parse datasets/samples/structural-variants.txt --parser auto --db "$db" \
  --retain-unknown --unknown-retention representative || test "$?" -eq 1
group_id=$(logbridge unknown list --db "$db" | python -c 'import json,sys; print(max(json.load(sys.stdin)["groups"],key=lambda g:g["occurrences"])["group_id"])')
logbridge unknown analyze "$group_id" --variants --json --db "$db"
logbridge serve --db "$db"
```

Open **Parser Studio → the group with three observations → Structure**. Two distinct bodies and a duplicate belong to this group. Across related fingerprints, `note` occurs in two of four distinct bodies, once empty and twice missing. Compare the field order in the expanded variant table. Either authentication group shows conflicting types for `port`. These comparisons leave stored IDs, mappings and parser rules unchanged. [Rules and limits](unknown-records.md#structural-comparison-v1)

## Analyze an unknown group

Run `logbridge unknown analyze GROUP_ID --db events.sqlite3 --json` with an ID from `unknown list`. The command reads the retained samples for that group in one snapshot. Omit `--json` for indented output.

Try the synthetic observations in a fresh temporary database. The parse step reports four unrecognized lines and exits 1 as expected.

```sh
db=$(mktemp -d)/analysis.sqlite3
logbridge parse datasets/samples/unknown.txt --parser auto --db "$db" --retain-unknown
logbridge unknown list --db "$db"
group_id=v1-70ce7a9b0ea573703a74958ab519b72c2840c68842f437c050acc53ab054d78c
logbridge unknown analyze "$group_id" --db "$db" --json
```

The first two records support a space-separated `key_value` layout. Both start with `SYN-OBS`. The `peer` position contains one IPv4 and one IPv6 address. Its network role stays unknown. The repeated firewall example above has only one distinct body and returns `insufficient_evidence`.

The report excludes complete records and provenance. **Key names and short stable literals can still contain sensitive data.** A null `layout` and warnings explain inconclusive results. [Evidence rules and limits](unknown-records.md#analyze-one-group)

## Review candidate field mappings

Use a group ID from `unknown list`. Both commands read one group without changing the database.

```sh
logbridge unknown suggest "$group_id" --db "$db"
logbridge unknown suggest "$group_id" --db "$db" --json
```

In addition to addresses the mapper supports source and destination ports, network protocol, firewall action, authentication outcome, HTTP status and original timestamp. Each suggestion requires an explicit label and compatible values across all distinct bodies in an inferred key-value layout. Two distinct bodies are the minimum. Duplicate records add no support. Generic labels such as `peer`, `PORT` and `STATUS` stay unresolved. Competing compatible aliases are withheld. Zero suggestions is a successful review.

The version 2 result includes original keys, aggregate counts and reasons. It omits observed values. A valid time without an offset can support `original_timestamp`. Only a group where every time identifies an instant qualifies for `normalized_timestamp`. Review creates no events or parser definitions.

### Review aliases and optional fields

**Suggested mappings** preserves each original key and explains the matched alias. Supported examples include `srcaddr`, `destinationAddress`, `source.port`, `network.transport` and `http.response.status_code`. Values must pass the target validator. A generic `IP`, `PORT`, `STATUS` or `RESULT` still needs manual review.

For fields that vary across related key-value fingerprints, inspect **Optional fields across variants** or the `families[].optional_mappings` array from `unknown analyze GROUP_ID --variants --db PATH --json`. Compare present, missing, empty and compatible counts. These rows are excluded from bulk acceptance. A family alone cannot authorize a parser. See [optional evidence](candidate-mapping.md#optional-evidence).

For native Zeek connections, supply the actual tab-separated `#path`, `#fields` and `#types` declarations in **Columns**. Review the endpoint roles and separately confirm Unix seconds before using `ts`. Other supported explicit unit labels include `unix_seconds` and `timestamp_ms`. Numeric size alone never establishes a time or unit. [Timestamp conversions](parser-definitions.md#unix-time)

Try [the synthetic discovery file](../datasets/samples/advanced-discovery.txt) in a fresh database. Expect 11 unrecognized lines, exit 1 from ingestion and four groups. The loop inspects all four.

```sh
db=$(mktemp -d)/mapping.sqlite3
logbridge parse datasets/samples/advanced-discovery.txt --parser auto --db "$db" --retain-unknown || test "$?" -eq 1
logbridge unknown list --db "$db" | python -c 'import json,sys; print(*(g["group_id"] for g in json.load(sys.stdin)["groups"]), sep="\n")' |
while read -r group_id
do
  logbridge unknown analyze "$group_id" --db "$db" --json
  logbridge unknown suggest "$group_id" --db "$db" --json
done
```

See [accepted labels, value checks, conflict rules and JSON versions](candidate-mapping.md).

## Explore unknown groups in Parser Studio

With the optional API dependencies installed, run this example in a fresh temporary database. The fixture deliberately matches no built-in parser. Expect eleven line diagnostics and exit 1 from ingestion.

```sh
db=$(mktemp -d)/studio.sqlite3
logbridge parse datasets/samples/advanced-discovery.txt --parser auto --retain-unknown --db "$db" || test "$?" -eq 1
logbridge serve --db "$db"
```

Open [Parser Studio](http://127.0.0.1:8000/#studio) from the sidebar. The example contains four groups, eleven retained samples and zero evictions. Search by all or part of a group ID. Select the ID to inspect its **Overview**, **Samples**, **Structure**, **Columns** and **Suggested mappings**. Use **Refresh** to take a new snapshot after collection or eviction.

The firewall, web and authentication groups support six, three and three suggestions respectively. The fourth group leaves three fields unresolved. Each decision draws on two distinct bodies. The web times qualify for UTC normalization, while one authentication time lacks an offset.

Use **Reveal samples** only when you need the original text and provenance. Switching sections or selecting **Hide samples** clears the displayed records. Treat field names and any screenshots as sensitive. [Discovery API and privacy](unknown-records.md#parser-studio-and-the-discovery-api)

### Edit and validate field mappings

In **Suggested mappings**, select **Edit mappings** for a group with an inferred layout. The editor starts with every target blank. Use **Accept** or **Reject** on a suggestion, pick another target, or select **Leave unmapped**. **Accept all compatible** fills only untouched suggestions whose targets are free. **Reset** clears a row for review. **Reset all** clears the draft.

Try these checks with the fixture above.

- In the six-field firewall group, accept all suggestions. Assign both `SRC` and `DST` to `source_ip`. Both rows are blocked until you correct the conflict. Restore `DST` to `destination_ip`.
- In the unresolved group, choose `source_port` for `PORT` and `http_status` for `STATUS`. Those assignments are compatible with this data, but you still need independent knowledge of the format to establish their meaning. Mapping `PROTO` to `network_protocol` fails because one observation is unsupported.
- In the authentication group, accept `EVENT_TIME` as `original_timestamp`. A missing time zone raises a warning. The original timestamp remains usable.

The server checks each change after a short pause. **Validate mappings** checks immediately. If retention changes the sample set, refresh and review the new evidence. The browser asks before discarding edits. Leaving the editor discards even validated drafts. Mapping validation alone creates no definition. [Draft validation rules and API](candidate-mapping.md#validating-a-draft)

### Review native columns

Start with synthetic data rows in a fresh local database. The discovery command reports three unknown rows and exits 1.

```sh
db="$(mktemp -d)/columns.sqlite3"
logbridge parse datasets/samples/native-columns.csv --parser auto --retain-unknown --db "$db" || test "$?" -eq 1
logbridge unknown list --db "$db"
logbridge unknown analyze v1-363609d9136bae0e406218899992316c752d74592342825330f6fe3e009a6f4e --columns --json --db "$db"
logbridge serve --db "$db"
```

1. Open [Parser Studio](http://127.0.0.1:8000/#studio), select the group and choose **Columns**. Check the six comma-separated positions, IP families and three empty final cells. Keep **Explicit selection only**.
2. Enter `SRC,DST,Destination Port,Protocol,Note,Spare` in **Column names** or leave it blank to assign roles manually. Confirm the order and select **Map columns**. Review and accept the four compatible suggestions. Leave the last two columns unmapped.
3. Generate `native-csv` version `1.0.0` with a display name and reviewed event classification. Check the detection rule, generate the definition, test samples and preview an event. The note contains a decoded comma and quote. The original log keeps its escaping.
4. Approve, register and separately activate the version under **Parsers**. After stopping the server, run `logbridge parse datasets/samples/native-columns.csv --db "$db" --parser native-csv`. Use **Reprocess samples** for explicit historical review instead of reading the file again if you want retained sample links.

The [column review guide](parser-generation.md#review-native-columns) also covers tab-separated Zeek metadata, automatic flow detection and the protected local API. Split headers and metadata from data rows before ingestion. Each physical line must be a complete record.

### Generate and test a parser

After mapping validation passes, choose **Generate parser**. For the synthetic firewall group, enter `demo-firewall`, `Synthetic firewall` and `1.0.0`. Review and confirm the event classification (for example, `network`, `firewall`, `lab`) and the `SRC=` prefix with its five additional key boundaries. Choose **Generate definition**, inspect the schema v1 JSON, then **Test samples**.

Expect three parsed firewall records from two distinct bodies. **Preview event** deliberately reveals one normalized event including its raw log. **Edit configuration** lets you revise the rule. **Copy definition** and **Download JSON** export an inactive draft. Testing never writes events, registers parsers or reprocesses history. Review [detection limits, API requests and CLI export checks](parser-generation.md) before using an exported definition.

### Approve and inspect a parser version

Choose the [independent firewall example](semantic-validation.md#parser-studio) and compare the client and server fields. After both checks pass, select **Review and register**. If labels are incomplete or unavailable, review the coverage gap and explicitly accept the risk to proceed. A failed comparison blocks approval. Check the identity, event classification, detection literals, mappings, sample results, unrelated controls and SHA-256. Expand **Full definition and value mappings** to check every conversion. Only approve a rule you understand. Acknowledge any warnings separately. Keep secrets and sample records out of the optional notes.

Check the approval box and choose **Approve and register**. LogBridge repeats the checks and saves the exact definition, approval and history together in the selected SQLite database. A restart preserves the registration. If a review expires after 15 minutes or the server restarts before approval, test again. If the samples changed, refresh the group and review the new evidence.

In **Parsers → Registered custom parsers**, choose **Inspect** to review the history, verify integrity or download the JSON. Repeat the Studio workflow with the same ID and a new version such as `1.1.0`, then select **Compare versions**. Both versions start **inactive**. Registration alone leaves the current parser selection unchanged. File-based loading through `--parser-dir` remains explicit.

Use the same database as the Studio example with the following read-only commands. Export requires a new destination file.

```sh
logbridge registry list --db "$db"
logbridge registry show demo-firewall 1.0.0 --db "$db"
logbridge registry verify demo-firewall 1.0.0 --db "$db"
logbridge registry export demo-firewall 1.0.0 --db "$db" --output demo-firewall-1.0.0.json
logbridge parser validate demo-firewall-1.0.0.json
```

Approval records a local decision without authenticating a person. The checks cover bounded examples and cannot rule out future collisions. A database administrator can rewrite a definition, its digest and its audit history. See the [registry API, transaction guarantees and limitations](registry.md).

### Activate, switch and roll back a parser

In **Parsers**, inspect an approved version and choose **Activate**. Confirm the parser ID, versions, digest and impact. Inspect another approved version to switch, or inspect the current one to **Roll back** to its immediate predecessor. **Deactivate** removes the ID from future selection. **Activation history** lists changes by revision. The selected version survives restarts.

For a CLI demonstration, use the same database and two approved versions from the walkthrough. Give `1.1.0` a different event type such as `perimeter`. Run these commands in the same shell after stopping the dashboard or set `db` to its database path. Type `yes` at each change prompt.

```sh
sample=$(mktemp)
head -n 3 datasets/samples/advanced-discovery.txt > "$sample"
logbridge registry activate demo-firewall 1.0.0 --db "$db"
logbridge parse "$sample" --parser auto --db "$db"
logbridge registry activate demo-firewall 1.1.0 --db "$db"
logbridge parse "$sample" --parser demo-firewall --db "$db"
logbridge registry rollback demo-firewall --db "$db"
logbridge parse "$sample" --parser auto --db "$db"
logbridge registry deactivate demo-firewall --db "$db"
logbridge registry history demo-firewall --db "$db"
logbridge parse "$sample" --parser auto --retain-unknown --db "$db"
```

With no other matching parser, the last command retains three observations and exits 1. Earlier events keep their original `parser_id`, `parser_version`, `definition_sha256` and `registry_revision`. File and browser parsing pin one selection per batch. Repeat an import preview after a registry change. UDP and TCP collectors check for changes at each heartbeat, normally about once a second. **Sources** shows each session's revision and any reload failure. Failed reloads reject incoming records until recovery.

Active parsers are scoped to the selected database. CLI files without `--db` continue to use the built-ins and optional `--parser-dir` files. Duplicate IDs across sources block loading. Multiple matches in automatic mode remain ambiguous. See [confirmation, retries, collision handling and the API](registry.md#activation-and-version-management).

### Reprocess retained samples

Activation only affects future ingestion. To derive events from retained observations, open the firewall group in **Parser Studio → Reprocess samples**, select the active parser and choose **Preview retained samples**. Check the version, digest, count unavailable through eviction and individual results. **Inspect event** reveals the original log. For a subset, uncheck samples and choose **Preview selection**.

Choose **Review and save** and confirm the successful results. Use **Reprocessing history** to revisit batches and **View batch events** to search their events. The inspector shows the original observation time and the separate reprocessing time. Historical events and sample bytes stay unchanged.

For a CLI example, start with the approved, inactive versions from the walkthrough. Use the group ID containing `SPT` from Parser Studio. Substitute the printed batch and event IDs in the inspection commands.

```sh
logbridge registry activate demo-firewall 1.0.0 --db "$db"
logbridge reprocess preview GROUP_ID --parser demo-firewall --db "$db"
logbridge reprocess confirm GROUP_ID --parser demo-firewall --parser-version 1.0.0 --db "$db"
logbridge reprocess history --db "$db"
logbridge reprocess show BATCH_ID --db "$db"
logbridge search --reprocessing-batch BATCH_ID --db "$db"
logbridge verify EVENT_ID --db "$db"
```

Each CLI confirmation shows a fresh in-memory preview. Type `yes` to save it. Add `--sample-id` once per desired sample or `--show-events` to print sensitive previews. Repeating preview with the same parser definition shows the already processed samples as skipped. Switch to `1.1.0` and review again to create additional events linked to their predecessors. This requires a separate `repeat` acknowledgement. [API requests, retention limits, retries and transaction guarantees](reprocessing.md)
