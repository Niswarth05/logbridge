# LogBridge v0.6.0 readiness

**22 December 2026 · Stage 8D · 0.6.0.dev0 · baseline f48bd00**

**GO for release approval.** No unresolved blocker in the tested local workflows. This is a development checkpoint. Before publishing, obtain approval, update the version and package documentation link, then rebuild and verify the actual release artifacts. See the [draft notes](release-notes-0.6.0.md).

## Endpoint evidence replay

Stage 8D repeated the frozen Stage 8C evaluation on both interpreters. The cohort manifest, control and fault labels, candidates, record counts, comparison counts, mismatches and parse errors matched the baseline. Only two decisions changed. On the same five equal-port UCI records, the correct and reversed definitions both moved from passed to partially assessed. Each still compared ten values with zero mismatches. Neither can establish port direction.

| Real and laboratory records, excluding the separate Elastic example | Stage 8C | Stage 8D |
|---|---:|---:|
| Faults detected | 6/9 (66.7%) | 6/9 (66.7%) |
| False passes on faulty trials | 1 | 0 |
| False positives on controls | 0/7 | 0/7 |
| Inconclusive trials (faulty / control) | 4 (2 / 2) | 6 (3 / 3) |
| Missed faults including abstentions | 3 | 3 |
| Decision coverage | 12/16 (75%) | 10/16 (62.5%) |
| Compared fields | 50,406/56,778 (88.8%) | 50,406/56,778 (88.8%) |

The safeguard removed a false assurance. It cannot identify which candidate is wrong using equal values alone. The entire UCI cohort still detects the reversal, including 3,279 failures and five equal-value matches. The [direction check](semantic-validation.md#endpoint-direction) uses jointly labeled examples across batch boundaries. A remaining mismatch always blocks new approval.

Including Elastic, decisions fell from 13/17 to 11/17 with 80,346/86,718 comparisons. The separate synthetic benchmark was byte-identical to Stage 8C on both interpreters (8/10 faults detected, zero false passes, zero false positives, four inconclusive trials and 12/16 decisions).

### Stage 8D checks

Both CPython 3.13.15 and 3.14.10 passed 885 tests each, up from 869. Ruff lint and formatting passed. The 67 mapping checks and 48 focused historical and registry checks passed. Eight real-data regression reports matched Stage 8C after excluding engine identity and timing or memory counters.

A database created with `f48bd00` included an approved equal-address parser that previously passed. Exact retry preserved its original pass, acknowledgement state, active definition, event provenance and three verified digests. The Stage 8A database also replayed successfully. Both database files remained byte-identical.

The following sections preserve Stage 8C measurements against `27b837d`, including packaging and performance. Use the table above for current assessment outcomes. The [reproduction commands](#reproduction) run the evaluator from the selected checkout.

## External records

The [offline evaluation](../benchmarks/real/independent.py) verifies pinned inputs from the [existing study](evaluation/real-world-evaluation.md#provenance-and-sampling). It freezes all label batches before constructing a candidate. The reference reader never consults a candidate, its mappings or its output. No external log data ships in the project.

| Reference | Distinct bodies | Fields assessed on the full control |
|---|---:|---|
| Loghub OpenSSH E1, E9, E10 | 519 | Publisher template and aligned message tokens establish user, password method, outcome, invalid-user marker, client IP and port. Destination port and UTC time are absent. |
| Online Shop | 4,058 | Independent combined-format reader checks HTTP status, body bytes and UTC timestamp. No assertion about original client identity or server vendor. |
| UCI firewall | 3,284 | CSV headers name both pre-NAT ports. The candidate uses fixed column positions. |
| IoT-23 benign 4-1 | 354 | Zeek header identifies originator and responder IPs, ports and protocol. The candidate reads positional TSV. |

All four controls passed on 8,215 distinct bodies across the four cohorts. The CSV and TSV cases use the existing held-out service and host-pair partitions. The log slices have been used in previous regression studies. These are source-based labels, without a second human adjudication. The deliberate mapping faults are experimental mutations on actual records. They do not measure field error prevalence.

| Fault on full cohort | Failed records | Records with indistinguishable values |
|---|---:|---:|
| UCI exchanged source and destination ports | 3,279 | 5 |
| UCI omitted destination port | 3,284 | 0 |
| UCI substituted both NAT columns | 3,138 | 146 |
| IoT-23 exchanged addresses | 354 | 0 |
| IoT-23 exchanged ports | 354 | 0 |
| IoT-23 exchanged TCP and UDP | 354 | 0 |

Each trial pairs a candidate with a cohort. A single failed comparison or labeled parse error fails that trial. There were no parse errors. Six full-cohort mutations failed. Three additional paired probes deliberately reduce evidence.

- On just the five UCI records with equal ports, both correct and reversed candidates passed. The faulty definition is a false negative even though every observed field value matches.
- On the IoT-23 records with only protocol labeled out of five fields, both the control and the address swap were partially assessed.
- With no IoT-23 labels, both were unassessed. No record is parsed without an expectation.

**Real and laboratory records** yielded 6/9 detections (66.7%), zero false positives among seven controls and three missed faults counting abstentions. One received a pass and two were inconclusive. Decision coverage was 12/16 (75%) and field coverage was 50,406/56,778 (88.8%). Trials reuse records. Field counts include every declared sample-field pair in every trial.

**Separate example corpus.** Elastic's Apache example has uncertain production origin. Its 9,980 distinct supported records matched all 29,940 HTTP comparisons. One truncated input is outside the supported cohort. Including this extra control, the scorer reports 13/17 decisions, 80,346/86,718 comparisons and zero false positives among eight controls. The fault counts stay unchanged.

**Separate synthetic benchmark.** The [Stage 8A suite](semantic-validation.md#synthetic-benchmark) detected 8/10 faults, including all eight fully labeled mutations. Two were inconclusive, zero received a false pass and zero of six controls failed. Coverage was 12/16 decisions and 86/102 field comparisons.

### Reproduction

Use the [pinned data and attribution instructions](evaluation/real-world-evaluation.md#reproduce-the-study). Set `DATA` to the local verified corpus directory. No network access is needed for scoring. The label pass stores only record counts and digests. Each cohort digest covers the concatenated sorted-key JSON batches of up to 32 distinct bodies. Both Python versions reproduced the same aggregate report and the frozen manifest.

```sh
python -m benchmarks.real.independent --data "$DATA" --labels-only > labels-manifest.json
sha256sum labels-manifest.json
python -m benchmarks.real.independent --data "$DATA"
python -m benchmarks.semantic_validation
```

The pre-evaluation manifest SHA-256 was `c1265caa04ca4f1714abfe33029857df2d188af331289633402754ed1881c16f`. The manifest pins this run, without certifying the quality of its labels.

## Approval review

The Studio client calls the protected test and registration endpoints. The [registration service](../src/logbridge/registration.py) owns the only application insertion path. It rebuilds the definition and reruns checks under the database writer lock. The CLI validation command and directory-based parser loading do not register versions.

Two defects reproduced at the baseline and passed regression tests after correction.

1. A final comparison failed with different labels, but a retry with the original unassessed receipt and acknowledgement registered the version. The failing request now invalidates only the matching current receipt under the review lock. Replaying the old request returns 409. A passing retest succeeds and a stale submission cannot revoke it.
2. An upload one byte above 256 KiB could fit the same base64 length as an allowed file. It was rejected with 422. The decoded byte check now returns 413 on both routes.

Verified failure and parse-error blocking, separate risk consent for partial and unassessed evidence, modified definitions, stale retained samples, changed file bytes, invalid labels, forged summaries, origin and CSRF checks, 901-second expiry and concurrent requests. Two identical current approvals produced one insertion and one replay. A superseded request returned 409. The [receipt limits](registry.md#local-api) still apply. Review state is per process, capped at 256 entries and valid for 15 minutes. A malformed upload produces no assessment. Operators can choose a narrow field list or supply poor labels. No reviewer identity is authenticated.

## Performance

Linux, CPython 3.14.10, one pinned CPU, SQLite on tmpfs. The same [probe](../benchmarks/review_performance.py) ran against exported source trees in rotating order. Discarded one warm-up per tree, then took medians of nine runs. Each run discards its first measurement and takes the median of 11 untraced timings and two separate Python allocation peaks. Validation includes reading the in-memory JSON and checking 32 labeled records with 96 values. Approval includes rebuilding, retesting and committing. Timing excludes fixture setup, HTTP, browser work and file selection.

| Median | 8A 778d01d | 8B 27b837d | 8C |
|---|---:|---:|---:|
| Independent validation, ms | 1.804 | 1.807 | 1.800 |
| Validation peak, bytes | 44,033 | 44,415 | 44,513 |
| Test without labels, ms | 2.881 | 2.912 | 2.880 |
| Approval without labels, ms | 3.642 | 3.737 | 3.676 |
| Approval without labels peak, bytes | 33,200 | 33,969 | 33,971 |
| Labeled test, ms | unavailable | 4.691 | 4.692 |
| Labeled approval, ms | unavailable | 5.577 | 5.545 |
| Labeled approval peak, bytes | unavailable | 59,630 | 59,756 |
| Mixed ingestion, events/s | 9,524 | 9,498 | 9,522 |
| Indexed search and count, ms | 0.348 | 0.354 | 0.349 |

Labeled approval added 1.869 ms (50.8%) and about 25.8 kB of traced allocations over current approval without labels. Compared with 8B, labeled approval time fell 0.6% and peak rose about 126 bytes. Validation peak rose about 98 bytes. Changes of this size fall within observed run variation. Peak values use `tracemalloc` and exclude native allocations and process RSS.

Each run parses, serializes and saves 1,500 mixed built-in events in 25-event batches. Search takes the median of 50 warmed calls returning 50 of 500 Nginx events. Ingestion rose 0.25% and search time fell 1.2% versus 8B. Current runs ranged from 9,095 to 9,649 events/s and 0.344 to 0.439 ms per search. No material median regression here. These comparisons provide no disk durability, saturation or production latency guarantee.

Run the current script by absolute path against each extracted tree using the same interpreter. Set `TREE` to its root and `PROBE` to the 8C script. The following command uses this host’s CPU affinity.

```sh
PYTHONPATH="$TREE/src:$TREE" taskset -c 3 python3.14 -B "$PROBE"
```

## Compatibility and distribution

- CPython 3.13.15 and 3.14.10 each passed 869 tests, up from 862. Ruff lint and formatting passed. The focused historical, registration, migration, activation and reprocessing selection passed 48 tests. Replaying an exact pre-8B approval on a copy of a Stage 8A database left the database byte-identical. The active parser still ran and three historical digests verified.
- The mapping selection passed 67 tests. Stage 4A had 3 correct suggestions and 8 correct abstentions. Stage 4B had 27 and 57. Neither had wrong suggestions or missed positives. Eight real-data regression reports matched 8B excluding engine hashes and timing or memory counters. Built-in replay matched all 4,615 supported main records plus 9,999 Elastic examples.
- Offline Chromium blocked external requests and captured 164 PNGs. [Representative views](screenshots.md#independent-validation) use lossless WebP. CLI, TCP and UDP followed activation from 1.0.0 to 1.1.0 and rollback. Historical review verified eight derived events, skipped four duplicates and preserved ten earlier events and twelve retained observations. Restart recovered batch and version links.
- Built the sdist from staged files and the wheel from that archive. Both passed strict Twine checks. Verified all 82 application files including local dashboard and Swagger assets. Four clean non-editable wheel installations covered CLI and API on both interpreters. A separate 3.14 CLI install from source also passed. All ran [installed-package checks](../scripts/check_install.py) outside the checkout and passed `pip check`. Each wheel install also passed six endpoint comparisons and rejected the reversed example with four mismatches.
- Experimental `uv audit` 0.13.13 reported zero vulnerabilities and zero adverse statuses across 28 resolved packages per Python profile. npm audit reported zero findings for the pinned Swagger UI distribution. Verified the [archive integrity](../src/logbridge/swagger_ui/VENDOR.md) and six vendored files. These are point-in-time checks against public package metadata. OS packages, interpreter, SQLite, build tools and an independent inventory of bundled JS are outside this check.

Real UFW validation, Windows and macOS, other Python versions and sustained disk-backed load were outside this run. No new dependency or database migration was introduced.
