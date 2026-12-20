# LogBridge 0.5.0 release notes — draft

**Unreleased.** This describes changes since v0.4.0. The package still identifies itself as `0.5.0.dev0`. No public download or release tag is implied.

## What changed

- **Local definitions.** Validate, test and load [versioned JSON parsers](parser-definitions.md). Schema v1 handles literal detection with key-value or delimited extraction. V2 adds single-record CSV, TSV and pipe data with confirmed column layouts. Use explicit selection unless a supported automatic flow rule has been reviewed. Earlier schema v1 definitions remain supported.
- **Unknown evidence.** Enable `--retain-unknown` with `--parser auto --db PATH` on a file or collector. It is off by default. Only eligible zero matches enter bounded discovery storage. Keep the latest samples or opt into representative retention. Browser imports continue to preview recognized events independently.
- **Parser Studio.** Review distinct sample support, uncertain layouts and optional fields. Distinguish suggestions from observed labels, operator-confirmed column metadata and manually assigned roles. Validate, generate, test and approve a parser. Registration creates an inactive version. Explicit activation, switching and rollback control future selection.
- **Historical review.** Preview retained samples against an active version. Confirming a batch creates new events and provenance links. Repeating a definition skips earlier work. A different definition requires repeat acknowledgement when earlier results exist.
- **Storage.** Files default to one committed event at a time. Collectors default to `--batch-size 25 --flush-ms 10`. These control waiting and batch size. They cannot bound lock or device latency. Search reads indexed fields when available. Review [performance and storage trade-offs](evaluation/performance-optimization.md) and the [current checks](release-readiness.md#performance-comparison).
- **Security.** All file parsers now reject records over 64 KiB including line endings. New POSIX databases and CLI definition exports request owner-only access. HTTP request checks, static asset restrictions, display escaping, error handling and verification of retained evidence were strengthened. The API extra constrains AnyIO to a patched range. [Security review](security/security-review.md)

## Upgrade rehearsal

1. Inventory the running version, database paths, active collectors, counts and representative verified IDs. Stop ingestion and drain collectors. Stop the dashboard. Pending previews and draft decisions are transient. Protect the database and its sidecars.
2. Follow the [backup procedure](../SECURITY.md#back-up-and-restore). Keep an untouched pre-upgrade snapshot. Rehearse on a second private copy. Check permissions on existing files because the upgrade leaves them unchanged.
3. Create a new virtual environment and install from the reviewed source or wheel using the [quickstart](quickstart.md). Run `python -m pip check` and `logbridge --version`. Reinstall the API extra if using the dashboard.
4. Set `db` to the **rehearsal copy**. Run `logbridge search --db "$db" --count` and `logbridge verify EVENT_ID --db "$db"` for saved IDs. Reads use the existing schema. The first event writer builds missing search rows and indexes under a write lock. Allow free disk space and maintenance time. The [3,000-row experiment](evaluation/performance-optimization.md#durable-ingestion) measured roughly 400 additional bytes per mixed event. This is a workload-specific estimate.
5. On the disposable copy only, ingest the four-event fixture with `logbridge parse datasets/samples/nginx.log --parser nginx --db "$db"`. Confirm the count increased by four and recheck the same old IDs. Existing JSON and recorded digests stay intact. A missing legacy digest remains missing. Discovery, registry and reprocessing tables are added on their respective writes. The first v2 registration against an earlier development registry may rebuild its definition table transactionally. See [native versions](registry.md#native-column-versions).
6. After a successful rehearsal, use the reviewed environment for the controlled cutover. Keep old processes stopped. Recheck counts, verification and collector status. For recovery, stop writers, preserve the new database separately and restore the untouched snapshot in a fresh directory with the earlier application. A restore loses subsequent changes unless reconciled separately. In-place downgrade is untested.

## Limitations

Unlabeled fields need external knowledge. Passing bounded tests cannot rule out future detector collisions. Evicted samples cannot be reprocessed. Plaintext Syslog cannot prove sender identity or durable delivery. Local API clients share operator access. Verification cannot prevent coordinated replacement of bytes and digest. Real UFW service validation is pending. See the [readiness report](release-readiness.md) for publication blockers.
