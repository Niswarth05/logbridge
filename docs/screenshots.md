# Dashboard tour

Independent validation and approval show LogBridge 0.6.0.dev0. The other views show 0.5.0.dev0. All captures come from offline Chromium tests. All data is synthetic. The [five-minute demo](demo.md) uses a smaller case. Select a screenshot for its full resolution.

## Dashboard overview

Compare parser volumes, HTTP responses and recent activity.

[![Dashboard overview in LogBridge](assets/screenshots/overview.webp)](assets/screenshots/overview.webp)

## Event explorer

Find a normalized event using the filter bar.

[![Event explorer in LogBridge](assets/screenshots/events.webp)](assets/screenshots/events.webp)

## Event inspector

Compare the original SSH record with normalized fields and verify the saved JSON.

[![Event inspector in LogBridge](assets/screenshots/inspector.webp)](assets/screenshots/inspector.webp)

## Live sources

Review TCP and UDP observations, connection status and persistence counters.

[![Live sources in LogBridge](assets/screenshots/sources.webp)](assets/screenshots/sources.webp)

## Browser import

Inspect valid records and the line 2 rejection before confirming a mixed file.

[![Browser import in LogBridge](assets/screenshots/import.webp)](assets/screenshots/import.webp)

## Parser Studio discovery

Find four unknown groups from eleven retained observations.

[![Parser Studio discovery in LogBridge](assets/screenshots/discovery.webp)](assets/screenshots/discovery.webp)

## Structural analysis

Review key order, types, duplicate counts and distinct support.

[![Structural analysis in LogBridge](assets/screenshots/structure.webp)](assets/screenshots/structure.webp)

## Mapping editor

Check all six firewall assignments against the retained examples.

[![Mapping editor in LogBridge](assets/screenshots/mapping.webp)](assets/screenshots/mapping.webp)

## Generated parser preview

Inspect the generated JSON before running sample tests.

[![Generated parser preview in LogBridge](assets/screenshots/definition.webp)](assets/screenshots/definition.webp)

## Independent validation

Both drafts passed the structural checks. With independent labels, the first matched all five values.

[![Five matching field comparisons](assets/screenshots/semantic-passed.webp)](assets/screenshots/semantic-passed.webp)

The second draft reversed the source and destination. The two mismatches block approval.

[![Two endpoint mismatches and blocked approval](assets/screenshots/semantic-reversed.webp)](assets/screenshots/semantic-reversed.webp)

The port values below both equal 80. All five values match, but reversing the ports would produce the same result. Only the ports are marked partial. Approval requires risk acknowledgement.

[![Equal ports leave direction unresolved](assets/screenshots/semantic-equal-ports.webp)](assets/screenshots/semantic-equal-ports.webp)

## Parser approval

Only one of five fields was assessed here. Registration requires a separate acknowledgement of that risk.

[![Parser approval in LogBridge](assets/screenshots/approval.webp)](assets/screenshots/approval.webp)

## Version management

Follow activation, version switching and rollback by revision.

[![Version management in LogBridge](assets/screenshots/versions.webp)](assets/screenshots/versions.webp)

## Historical reprocessing

Review successful and skipped samples before saving derived events.

[![Historical reprocessing in LogBridge](assets/screenshots/reprocessing.webp)](assets/screenshots/reprocessing.webp)
