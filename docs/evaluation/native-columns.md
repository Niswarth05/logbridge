# Native column evaluation

Stage 7A.1 · LogBridge 0.5.0.dev0 · 19 December 2026 · Baseline `60b4f0b9cd5390583faa464dca1d06a4e140b63a`

**Both native schemas reached approval and activation with explicit selection.** The reviewed definitions reproduced the original text and every scored field on 3,638 regression rows and 4,784 additional firewall rows. Automatic selection remains unproven on these real sources.

## Protocol and baseline

The [Stage 7A report](real-world-evaluation.md) records source terms, attributions, sampling, labels, grouping and quarantine rules. The [manifest](../../benchmarks/real/sources.json) pins the inputs. This supplement uses the same UCI Internet Firewall Data and IoT-23 benign capture 4-1. It retains the original bytes, including line endings. No row was converted to key-value text, truncated to the scored positions or merged across groups.

The original unassisted benchmark replay matched the archived output on every top-level section except the engine checksum. The original 20,644-record main corpus still gave 4,614 exact built-in events from 4,615 in scope. Discovery still retained 326 of 5,612 observations in 104 groups. Native mapping still had zero suggestions on 66 positions with 18 eligible roles. The old named controls still require conversion and remain outside the native results.

The [supplement](../../benchmarks/real/native.py) confirms the exact UCI header and first eight Zeek declarations as a scripted operator. It assigns the same source-defined roles as the Stage 7A workflow. The operator policy, metadata and selected targets are human assistance. The study has no independent reviewer. Only discovery samples enter parser generation. It freezes the first approved version before scoring evaluation records. Database changes take place only in temporary stores.

## Discovery and ingestion

| Measure | UCI firewall CSV | IoT-23 labeled TSV |
|---|---:|---:|
| Original selected data rows decoded at reference width | 4,096 / 4,096 | 452 / 452 |
| Discovery observations entering unknown storage | 807 / 807 | 98 / 98 |
| Fingerprint v1 groups | 1 | 2 |
| Retained across groups | 5 | 6 |
| Stage 7A dominant group | 12 positions, no safe prefix | Ambiguous separators |
| Native dominant group | 12 columns, comma | 21 columns, tab |
| Stage 7A direct generation | Blocked | Blocked |
| Stage 7A.1 approved selection | Explicit | Explicit |

Both dominant groups had five retained observations. The remaining Zeek group had one observation and insufficient independent evidence. The label suffix stays inside the last tab cell, including its spaces. Width checks cover all selected data rows, including the five quarantined UCI rows. Those five never enter accuracy scores. Header and metadata lines are separate inputs. Width agreement does not measure normalization or establish that another producer uses the same roles.

## Mapping

Use the same three 16-body discovery probes and [reference labels](../../benchmarks/real/metrics.py) as Stage 7A. They score 12 positions twice for UCI and the first seven for Zeek. The binary and mixed UCI probes overlap. Neither the remaining 14 Zeek positions nor fields outside the existing nine mapping targets contribute to these scores.

| Evidence | Correct | Wrong | Correct abstentions | Missed roles | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| Native without labels, original probes | 0 | 0 | 21 | 10 | Undefined | 0% |
| Confirmed UCI binary header | 3 | 0 | 9 | 0 | 100% | 100% |
| Confirmed UCI mixed header | 2 | 0 | 10 | 0 | 100% | 100% |
| Confirmed Zeek fields | 1 | 0 | 2 | 4 | 100% | 20% |
| **Automatic suggestions after header confirmation** | **6** | **0** | **21** | **4** | **100%** | **60%** |

Precision is correct suggestions divided by all suggestions. Recall divides by all eligible roles. Coverage after confirmation is 6/31. This equals the earlier named control result on these probes without rewriting records. Direction remains unresolved on unnamed IP positions.

**Actual reviewed definitions** use a different denominator. The UCI operator accepted both pre-NAT port suggestions and withheld the action suggested by the narrow retained window because a reset verdict elsewhere in discovery lacks a translation. Both NAT ports stayed unmapped. The Zeek operator accepted protocol and assigned four originator/responder roles manually. Together this yielded 7/7 reviewed targets, with three accepted suggestions, four manual assignments, one withheld suggestion and no post-scoring adjustments.

## Frozen evaluation

| Dataset | Exact native events | Correct present-value checks | Unsupported data rows | Warnings |
|---|---:|---:|---:|---:|
| UCI prior regression | 3,284 / 3,284 | 6,568 / 6,568 | 0 | 0 |
| IoT-23 prior regression | 354 / 354 | 1,770 / 1,770 | 0 | 0 |
| Additional UCI services | 4,784 / 4,784 | 9,568 / 9,568 | 0 | 0 |

Exactness requires parser identity, complete raw text, matching field types and both ports for UCI or both IPs, both ports and protocol for Zeek. It makes no accuracy claim for other fields. The previous direct-generation failures have no normalization denominator. The earlier converted controls scored 3,638/3,638 on transformed rows.

The additional cohort uses the same archive and selects distinct original bodies outside all 460 Stage 7A destination services. This leaves 4,976 candidates. Removing near copies of any previously selected row, ignoring both destination port columns, leaves 4,784. These rows were unseen by the earlier evaluation and excluded from training. They share the same collection environment. No additional independent Zeek records were available. The fresh partition SHA-256 is `09ac98aed00d985350a928577a391e605b61322650d951059cd239cd0b859716`.

### Detection and failure modes

- Two UCI ports provide insufficient discrimination. Explicit selection was required.
- A five-field automatic flow draft parsed 5/5 Zeek discovery samples but matched one control from the other Zeek fingerprint. This was a same-source collision. The approval gate blocked it. A separate explicit draft passed without changing the grouping or removing the control.
- The approved definitions made zero automatic matches on either positives or negatives by design. Forcing the UCI definition on 21,743 unrelated held-out rows emitted zero events. Forcing the Zeek definition on 24,673 unrelated rows also emitted zero. The controls overlap and provide little coverage of similar tables. These results cannot establish automatic detector precision.
- The live automatic path was exercised separately on synthetic TSV data. Lookalike five-field flows can share the same shape. Other limitations include unsupported multiline records, changes in column order, mixed verdicts, numeric epochs, and fingerprint fragmentation. See [supported dialects](../parser-definitions.md#version-2).

### Registration and historical evidence

For each native source the workflow tested five retained samples under each of two approved versions. The second changed only the declared version. Preview left database bytes intact. Confirmation saved 20 events with 20 verified SHA-256 digests and 10 previous-event links. Repeated previews skipped all 20 previously processed observations for their respective versions. Rollback restored version 1.0.0 and skipped its original five samples per source. Retained rows, original bytes, source digests, event payloads and the checked provenance links survived. The replay clock and line numbers describe the evaluation stream.

## Reproduction

From the repository root with the verified private data directory, run the following offline commands. Use the [acquisition guide](real-world-evaluation.md#reproduce-the-study) if the files are absent. External datasets, databases and generated reports stay outside Git.

```sh
make benchmark-real REAL_REPORT=dist/stage7a1-baseline.json
.venv/bin/python -m benchmarks.real.native --data dist/real-data --output dist/stage7a1-native.json
```

The two source copies and isolated Python 3.13.15 and 3.14.10 environments produced byte-identical reports for each protocol.

| Artifact | SHA-256 |
|---|---|
| Preserved Stage 7A output | `ff3754e795edb65ed35ab945d660f9ebbf7e0510237b67065a540d0c08c0e2e0` |
| Stage 7A replay | `390bc855f48a7d75934cbd9021cf0f2e6360b4b594296c5bd7a9d63f9338b5ca` |
| Native supplement | `0e6252fd342b4ea0ccba5d3f3e520d58e581ab3a01dbaae0a53168246d97c4f8` |
| Engine module digest | `5403829245dce90ccf33c804378ac3770d459c2c637a81bf001fbbd3959684b0` |
