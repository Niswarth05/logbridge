# Historical unknown log reprocessing

Reprocessing is an explicit operation on **one retained group and one active registered parser** in the same local database. Approval, activation, switching, rollback and ordinary discovery never start it. File-based definitions and built-ins remain available to ordinary ingestion.

## Review and confirm

1. Open the group in Parser Studio and select **Reprocess samples**. Choose an active version and **Preview retained samples**. Historical occurrences include observations already lost to retention. Only retained IDs are selectable.
2. Check the group, definition SHA-256, version and registry revision. Uncheck rows and choose **Preview selection** for a subset. Selecting a different parser clears the result. **Inspect event** deliberately reveals a successful normalized event, including its raw log. Keep captures private.
3. Review the counts and each outcome. A detection miss means the selected detector rejected the record. A parse failure means the record failed validation. Both count as failed. Warnings count validation messages on successful events. Skipped rows already have a derived event from this definition. The three counts successful, failed and skipped sum to the attempted count.
4. Choose **Review and save**. A separate acknowledgement is required for any successful sample previously saved under another definition. Confirm to append the previewed events. Closing the dialog before confirmation leaves the database unchanged. A preview with no successes has nothing to commit.
5. Open **View batch events** or use **Parser Studio → Reprocessing history**. Follow an event to see the original observation, parser metadata and reprocessing time. The prior-event links on the batch allow comparison after a version switch.

The [CLI walkthrough](../README.md#reprocess-retained-samples) follows the same flow. Each CLI invocation owns its own preview memory. The interactive `confirm` command displays a fresh preview on stderr and waits for `yes`, then `repeat` when needed. A prior standalone `preview` is advisory. Use `--parser-version` to pin an active version and repeat `--sample-id` for a subset. Only use `--show-events` where printing sensitive content is appropriate.

## Local API

All paths below are relative to `/api/v1/reprocessing`. The server selects the database at startup. POSTs require same-origin JSON, an exact Origin and the `X-LogBridge-CSRF` token from `GET /api/v1/imports/csrf`. Bodies are limited to the smaller of 4096 bytes and the configured upload limit. Duplicate keys, unexpected fields, query parameters on POST and non-boolean confirmation flags are rejected. Responses use `Cache-Control: no-store`.

| Request | Input and result |
| --- | --- |
| `POST /preview` | Supply `group_id` and `parser_id`. Optionally pin `sample_revision`, `registry_revision`, `parser_version` and a nonempty list of distinct `sample_ids`. Returns a batch ID, evidence summary, counts and sample results without raw records. |
| `POST /{batch_id}/inspect` | Supply `sample_id` for a successful pending result. Returns the full event. |
| `POST /{batch_id}/confirm` | Supply `{"confirmed":true}`. Include `"allow_repeat":true` only after reviewing repeated processing. Returns the saved batch, event references and `replayed`. |
| `GET` at the base path | Page through committed batches newest first with optional `group_id`, `limit` (1–50, default 20) and zero-based `offset`. |
| `GET /{batch_id}` | Inspect a committed batch, including failed and skipped IDs and links to previous and resulting events. |

Use the group detail's `revision` for `sample_revision` and `GET /api/v1/registry/active` for the selected version and registry revision. The service reads current evidence itself even when those preconditions are omitted. Search with `GET /api/v1/events?reprocessing_batch=BATCH_ID`. Event detail adds `reprocessing_provenance` separately from stored JSON. Verification still covers the exact saved event JSON.

## Transaction and evidence boundaries

- The service takes one read-only SQLite snapshot. It uses the existing registry integrity, approval and conflict checks, verifies SHA-256 against each original byte sequence, then calls the selected detector and declarative parser. Collector input follows the same Syslog priority handling as live ingestion. Original line endings and transport payloads survive in the event's raw text. Event IDs and processing timestamps are created once during preview.
- The server keeps the exact serialized successful events in memory for ten minutes by default. Limits are two simultaneous previews, 16 retained samples per group, eight pending batches, 8 MiB per batch and 32 MiB total serialized preview data. Oldest pending previews leave first under pressure. Expiry, restart or another server process can make a pending ID unavailable (410). Preview again. Never send a client-generated result for persistence.
- Confirmation takes a SQLite immediate transaction and rechecks the ordered sample IDs, occurrence count, original payload digests, observation metadata, selected IDs, prior results, parser version, definition digest and global registry revision. A registry change anywhere in this database or a changed group requires a fresh review. An integrity mismatch blocks saving. A failed write rolls back schema changes, events, digests, batch and item rows together. Retry the same confirmed ID after a lost response. Committed IDs return the saved result even after restart.
- `reprocessing_batches` records the selection, counts and UTC save time. `reprocessing_items` keeps each sample ID, result, diagnostic, warning count, original digest and source metadata, plus current and previous event references. A partial unique index on sample ID and definition digest covers successful results. Independent observations of identical text can each yield an event. Concurrent overlapping previews become stale after a competing success.
- These tables have no cascading link to the retention store. They survive eviction without copying raw payloads to audit rows. An evicted observation cannot be reprocessed again. Failed samples remain subject to normal retention. The observation timestamp describes original ingestion or reception. The batch timestamp describes saving, and an event timestamp still comes only from the record. Historical derivation does not increment collector counters or create new live observations.
- Treat the database as sensitive. Digests detect disagreement with recorded bytes. Anyone able to rewrite both content and audit evidence can defeat these checks. The local service does not authenticate an operator or a network peer. History grows with confirmed batches independently of discovery limits.
