# Semantic mapping on native records

Stage 7A.3 · LogBridge 0.5.0.dev0 · 19 December 2026 · Baseline `a20c6aa440c4d433167540769a5cceb0ae6bcc25`

**Confirmed headers recovered the four missing Zeek endpoint roles.** On the original 31 positions, correct suggestions rose from 6 to 10, with no incorrect suggestions. Without labels, none of those ten roles was suggested. This is a result for three small probes from two known schemas, with overlapping UCI samples. It does not estimate transfer to arbitrary logs.

## Baseline and failure analysis

Before editing the mapper, the two earlier replays matched the archived reports at the checkpoint byte for byte. Their SHA-256 digests were `c771a2aec8122e2e7324799a34e8c26eeb80e421076b044fdddc860044a60835` (Stage 7A) and `ec0028e7aad631bf7241393f44d643eb75d6ca77ff950762fa0b3cb40acea748` (Stage 7A.1). The original synthetic baselines also passed. See [source terms, sampling and labels](real-world-evaluation.md), [native column review](native-columns.md) and [structural comparison](structural-groups.md). All earlier benchmark code, labels and reports remain unchanged.

**All four scored misses had the same cause.** On the 16-body Zeek discovery probe, all addresses were IPv4 and both ports had integer shapes. The mapper reported `unsupported_key` for the four `id.*` columns. The other categories below explain exclusions, abstentions or barriers outside the ten positive labels. They are not additional missed positives.

| Category | Sanitized evidence and decision |
|---|---|
| Unknown aliases | `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p` lacked reviewed roles. Require the typed connection schema and observed value checks. |
| Unsupported representations | Numeric protocol IDs, reset verdicts and unapproved status translations stay unmapped. A mixed UCI action column can contain unsupported values even if a short window looks binary. |
| Missing semantic context | Two unlabeled IPs establish types only. Connection direction requires a source specification. A generic event outcome does not imply authentication. |
| Ambiguous labels | `IP`, `PORT`, `STATUS` and `RESULT` lack roles. NAT ports must not replace the source's pre-translation ports. |
| Optional fields | A key absent on some records splits v1 fingerprints. Separate family evidence can support review. Empty, missing, invalid and duplicate observations have distinct effects. |
| Timestamp representation | Numeric `ts` previously had no unit-aware conversion. The old seven-position Zeek probe reserves position zero for abstention. Score explicit Unix conversion separately. |
| Insufficient evidence | All 39 insufficient discovery groups contained only one distinct body even before retention. A copy, a type declaration or a marker cannot supply another observation. |
| Structural limits | Of 37 ambiguous layouts, 36 contained competing separators. A strict tab codec plus confirmed headers resolves the main Zeek case. Punctuation in a JVM clock, prose and an over-width HDFS record do not establish column roles. |

The primary verdicts remain 28 inferred, 37 ambiguous and 39 insufficient across 104 development fingerprints. The confirmed Zeek interpretation applies to a separate column review. No structural threshold changed. Relationships still cannot assign direction from position. The Stage 7A.2 replay matched every non-resource metric, including 5,286 evictions and 158 retained representative profiles.

## What changed

The [whole-name rules](../candidate-mapping.md#whole-name-rules) restrict ASCII spelling variants and dotted paths. Label collisions and incompatible values stop proposals. Operator-confirmed [Zeek connection records](https://docs.zeek.org/en/current/reference/logs/conn.html) use originator as source and responder as destination of the initiating flow. The typed quartet must be present. Port proposals require TCP or UDP throughout the probe. All 98 discovery rows used these protocols. No guesses are made about the identity of a sender or every packet direction.

Named keys with explicit Unix units can authorize timestamp conversion. Zeek requires an additional time confirmation and a typed `ts` declaration. [Zeek's timestamp examples](https://docs.zeek.org/en/current/tutorial/logs.html#zeek-log-formats) show epoch seconds with a fractional component. The original timestamp string survives exactly. Numeric conversion uses integer microseconds with [bounded precision](../parser-definitions.md#unix-time).

## Scoring and controls

The original probes use at most 16 distinct unmodified data lines each. UCI contributes 12 positions twice, once with binary actions and once with mixed actions. The probes can overlap. Zeek contributes the first seven positions of its 21-cell TSV. Automatic mode sees raw rows alone. Header mode supplies the actual UCI header or Zeek declarations. The manual mode uses a scripted reviewer with known source roles and validates every assignment. It is an upper-bound control, without an independent reviewer.

Each decision counts once per position. Correct abstentions require an intentionally unmapped label. A wrong target is incorrect and also misses a positive if applicable. Precision divides correct by emitted suggestions. Recall divides correct by eligible positions. F1 divides twice the correct by twice the correct plus wrong plus missed. Coverage is emitted decisions divided by all positions. Accuracy includes correct abstentions. A dash means no predictions and undefined precision. Manual counts describe final assignments. Corrections count additions or removals needed to reach the reference from the indicated mode.

| Original probes | Correct | Wrong | Correct abstentions | Missed | Precision | Recall | F1 | Coverage | Accuracy | Corrections |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Automatic, both versions | 0 | 0 | 21 | 10 | — | 0% | 0% | 0% | 67.74% | 10 |
| Confirmed headers, baseline | 6 | 0 | 21 | 4 | 100% | 60% | 75% | 19.35% | 87.10% | 4 |
| Confirmed headers, current | 10 | 0 | 21 | 0 | 100% | 100% | 100% | 32.26% | 100% | 0 |
| Scripted manual, current | 10 | 0 | 21 | 0 | 100% | 100% | 100% | 32.26% | 100% | 0 |

### Field-level results

Correct identifications divided by labeled positive positions, with zero wrong suggestions in each run. Automatic mode missed all eligible roles.

| Target | Automatic | Former headers | Current headers | Reviewed |
|---|---:|---:|---:|---:|
| Source IP | 0/1 | 0/1 | 1/1 | 1/1 |
| Destination IP | 0/1 | 0/1 | 1/1 | 1/1 |
| Source port | 0/3 | 2/3 | 3/3 | 3/3 |
| Destination port | 0/3 | 2/3 | 3/3 | 3/3 |
| Network protocol | 0/1 | 1/1 | 1/1 | 1/1 |
| Firewall action | 0/1 | 1/1 | 1/1 | 1/1 |

UCI binary and mixed probes remain 3/3 and 2/2. Zeek moved from 1/5 to 5/5. The broader unassisted Stage 7A study still has zero suggestions, 48 correct abstentions and 18 missed roles on 66 positions. Unsupported fields include numeric protocol representations, unsupported action translations and non-network counters. Unverifiable roles include generic status and undirected endpoint labels. Authentication and HTTP status have no header-assisted positive denominator in these two sources. Fourteen other Zeek cells were outside the labeled positions. A position excluded by the protocol is never counted as a correct mapping.

**Actual reviewed definitions** have a different denominator. The original workflow still withholds one UCI action suggestion because of other discovery values. Zeek now accepts five suggestions instead of one and needs zero additional endpoint assignments instead of four. Both reviewed definitions remain explicit-only. Their definition digests, activation, verification and historical results were unchanged. Reviewed field and raw-text checks still passed on 3,284 UCI and 354 Zeek regression rows and 4,784 prior additional UCI rows.

**Separate timestamp trial.** With the extra Unix confirmation, a draft built from the original 16 discovery rows matched all 354 prior held-out Zeek records on raw text, original timestamp and UTC instant. The independent check used Decimal arithmetic and a UTC epoch. This adds no positives to the original benchmark. No fresh Zeek capture was available.

## Additional evaluation

The [new labels](../../datasets/samples/semantic-mapping.json) were written before implementing the aliases. Synthetic cases exercise spelling changes, role conflicts, unsupported representations, maliciously similar names, repeats, explicit units and optional fields. The four optional probes score one designated key each. Existing Stage 4A and 4B results remain 3 and 27 correct suggestions, 8 and 57 correct abstentions and zero errors or misses.

For fresh UCI data, exclude all three earlier cohorts and near copies ignoring the two destination-port columns. Select the next 4,096 distinct original rows in SHA-256 order. These span 126 destination services within the same environment. The concatenated line-digest hash is `de1aa0cd2e1ccbde8650978fe7d8c01ca76d97feb42d25a7a2112ee66de7b1c0`. Score positions using two new 16-body probes. Separately, a reviewed parser frozen on the old discovery split reproduced source port, destination port and raw text **4,096/4,096 each**. No held-out rows were used to extend the vocabulary.

The unfamiliar-source check uses three [AWS published VPC flow examples](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-records-examples.html) with the [default field order](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html). These are public documentation examples, not evidence from another deployment. The three TCP rows include IPv4 and IPv6. All 14 whitespace positions are unlabeled in the input. Studio's confirmed-column dialects exclude whitespace, so header mode has no result. Four documented endpoint assignments pass manual validation. Numeric protocol, a mixed verdict column, interval boundaries and other metadata remain outside those four roles.

| Probe | Correct | Wrong | Correct abstentions | Missed | Precision | Recall | F1 | Coverage | Accuracy | Corrections |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Fresh UCI automatic | 0 | 0 | 19 | 5 | — | 0% | 0% | 0% | 79.17% | 5 |
| Fresh UCI headers | 5 | 0 | 19 | 0 | 100% | 100% | 100% | 20.83% | 100% | 0 |
| Fresh UCI manual | 5 | 0 | 19 | 0 | 100% | 100% | 100% | 20.83% | 100% | 0 |
| AWS automatic | 0 | 0 | 10 | 4 | — | 0% | 0% | 0% | 71.43% | 4 |
| AWS manual | 4 | 0 | 10 | 0 | 100% | 100% | 100% | 28.57% | 100% | 0 |
| Synthetic aligned | 21 | 0 | 21 | 0 | 100% | 100% | 100% | 50% | 100% | 0 |
| Synthetic optional | 1 | 0 | 3 | 0 | 100% | 100% | 100% | 25% | 100% | 0 |

These perfect assisted scores do not resolve unlabeled formats, prove automatic format detection or guarantee correct interpretation of mislabeled logs. A limited retained sample can hide incompatible values or missing fields. The optional-field trial is synthetic and small. See [structural limits](../unknown-records.md#structural-comparison-v1).

## Offline reproduction

Use verified files from the [original acquisition](real-world-evaluation.md#reproduce-the-study). Keep all reports in an ignored folder. The [new harness](../../benchmarks/real/semantics.py) reads pinned data without network access. It generates temporary databases only.

```sh
make benchmark-real REAL_REPORT=dist/replay-73-main.json
.venv/bin/python -m benchmarks.real.native --data dist/real-data --output dist/replay-73-native.json
.venv/bin/python -m benchmarks.real.structural --data dist/real-data --output dist/replay-73-structural.json
.venv/bin/python -m benchmarks.real.semantics --data dist/real-data > dist/replay-73-semantic.json
.venv/bin/python -m pytest -q tests/test_semantic_mapping.py
```

The optional `--aws dist/stage73-aws.txt` input uses the first two default version-2 TCP examples and the IPv6 TCP example, single spaces and LF endings, in document order. The accepted SHA-256 is `27a81e72647b4ec123630171450ebe40bb1991c0a1d7b74961affb8cd83852f4`. Without this input the report marks AWS unavailable. No external examples are distributed in Git.

Python 3.13.15 and 3.14.10 produced identical semantic results on separately verified input copies. The two earlier parser benchmark outputs also matched across versions. The structural comparison excludes timing and allocation counters when checking reproducibility.
