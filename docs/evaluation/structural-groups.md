# Structural grouping and representative retention

Stage 7A.2 · LogBridge 0.5.0.dev0 · 19 December 2026 · Baseline `82aa751226a3dd2f63eb6272f612c2756e48df4d`

**Secondary comparison reduced mixed-template groups from 29 to 12 on development data and 24 to 6 on held-out data.** The 104 original discovery fingerprints remain unchanged. At five samples per fingerprint the representative policy preserved 158 structural profiles instead of 137. It also increased ingestion cost. One held-out ZooKeeper template fragmented. The original layout and mapping scores did not improve.

## Baseline investigation

Before editing, the [Stage 7A](real-world-evaluation.md) and [7A.1](native-columns.md) replays reproduced the archived Stage 7A.1 results byte for byte. The two baseline report SHA-256 values were `390bc855f48a7d75934cbd9021cf0f2e6360b4b594296c5bd7a9d63f9338b5ca` and `0e6252fd342b4ea0ccba5d3f3e520d58e581ab3a01dbaae0a53168246d97c4f8`. The following examples are synthetic reductions. Only discovery data informed the grouping rules.

- **Collisions.** Fingerprint v1 maps both `Jan  1 10:00:00 host mail[5]: Ready 1` and `Jan  1 10:00:00 host ssh[7]: Notice 2` to the same sequence of classes. The 29 mixed groups covered 2,027 observations. Latest-five retention left multiple labels visible in only 23 of them. Program or logger markers help, but matching prose shapes and even matching emitters can describe different operations.
- **Fragmentation.** Nine reference labels spanned multiple fingerprints. Dynamic word counts and separators split prose. Reordering `LAB a=1 b=2` to `LAB b=2 a=1 note=` also changes the hash. Strong shared labels can recover the latter relationship. Anonymous columns or changing prose have much weaker evidence. A development trial using the outer program indiscriminately reduced Linux recall from 65.18% to about 57%. The selected comparison uses a parenthesized module when present.
- **Ambiguity.** Of 37 ambiguous layouts, 36 had competing separators. Hadoop (16) and ZooKeeper (13) have examples like `2000-01-01 12:00:00,123 INFO ...`. A comma inside a clock is a poor reason to split a message into columns. Linux (2), OpenSSH (4) and an IoT-23 TSV suffix with spaces (1) account for the rest. One HDFS layout exceeded 64 positions. Header comparison can separate templates without establishing a safe field layout. The existing Columns review can still resolve the dominant Zeek TSV.
- **Evidence scarcity.** Each of the 39 insufficient groups had only one distinct body even before trimming. Retaining more copies cannot fix this. Across 5,612 observations the latest-five policy kept 326 rows with 323 distinct bodies. Only Apache left distinct-body capacity unused. The 5,286 evictions reflect the budget. No group itself was evicted.

## Method

The [comparison harness](../../benchmarks/real/structural.py) reuses the original verified sources, labels, split, ingestion order, quarantine and zero-match gate. See the [source terms and sampling](real-world-evaluation.md#provenance-and-sampling). Each dataset and partition gets a new in-memory SQLite database per policy, with **128 groups and five observations per group**. Both use the real writer, identical observation clocks and the original v1 storage identities. Neither policy sees reference labels. See [relationship and retention rules](../unknown-records.md#structural-comparison-v1).

Development and held-out data never share comparison neighborhoods. The held-out rows were previously used by other stages. They exclude the five quarantined near copies, parser matches and known malformed records. The two combined HTTP sources supply no eligible unknown rows. Additional UCI rows use the first 4,096 distinct lines in SHA-256 order after excluding both earlier cohorts and near copies ignoring both destination port columns. They cover 133 previously seen destination services in the same archive. The hash of the concatenated line digests is `84b16087d33afacb4eddfedb4e8736473d3a1e79bfc4740865c69b18c93320e2`. This checks unseen rows in a familiar single-schema environment. There was no additional independent Zeek or Loghub cohort.

Use the verified local files and different report names for each run.

```sh
make benchmark-real REAL_REPORT=dist/stage7a2-baseline-replay.json
.venv/bin/python -m benchmarks.real.native --data dist/real-data --output dist/stage7a2-native-replay.json
.venv/bin/python -m benchmarks.real.structural --data dist/real-data --output dist/stage7a2-comparison.json
```

Python 3.13.15 and 3.14.10 produced identical non-resource metrics on two verified local copies. The two original benchmarks agreed byte for byte across interpreters and differed from pre-change results only in the engine digest. Original benchmark code and archives remain untouched.

## Pair grouping before eviction

Arrows show v1 → secondary comparison. A single value applies to both. The offline scorer compares all eligible observations within each dataset before eviction. This measures the partition rule under full evidence. Studio sees only surviving samples. Its visible counts appear separately below. A secondary partition never allocates an extra storage slot.

A mixed group contains multiple reference labels. A split label appears in multiple groups. Precision divides correctly grouped pairs by predicted pairs. Recall uses all same-label pairs as denominator. F1 equals twice the correct pairs divided by predicted plus reference pairs. Percentages use pooled pair counts across datasets, without cross-dataset pairs. A high-volume single-template source can dominate the pooled result.

### Development

| Dataset | Rows | Groups | Mixed | Split | Precision% | Recall% | F1% |
|---|---:|---:|---:|---:|---:|---:|---:|
| Apache | 860 | 3 | 0 | 0 | 100.0000 | 100.0000 | 100.0000 |
| HDFS | 453 | 6→8 | 2→0 | 1 | 95.9810→100.0000 | 99.9854 | 97.9423→99.9927 |
| Hadoop | 429 | 27→46 | 9→3 | 0 | 95.6659→98.4190 | 100.0000 | 97.7849→99.2032 |
| IoT23 | 98 | 2 | 0 | 1 | 100.0000 | 97.9592 | 98.9691 |
| Linux | 746 | 32→56 | 10→7 | 1 | 93.8324→98.0014 | 65.1830 | 76.9269→78.2921 |
| OpenSSH | 1283 | 15→16 | 1 | 5 | 99.0823→99.9972 | 98.3665 | 98.7231→99.1751 |
| UCI | 807 | 1 | 0 | 0 | 100.0000 | 100.0000 | 100.0000 |
| Zookeeper | 936 | 18→32 | 7→1 | 1 | 89.0122→99.9796 | 99.9705 | 94.1736→99.9750 |
| **Overall** | 5612 | 104→164 | 29→12 | 9 | 98.2552→99.8730 | 97.2862 | 97.7683→98.5626 |

### Held out

| Dataset | Rows | Groups | Mixed | Split | Precision% | Recall% | F1% |
|---|---:|---:|---:|---:|---:|---:|---:|
| Apache | 1140 | 3 | 0 | 0 | 100.0000 | 100.0000 | 100.0000 |
| HDFS | 1547 | 7→8 | 1→0 | 0 | 89.5351→100.0000 | 100.0000 | 94.4787→100.0000 |
| Hadoop | 1571 | 33→63 | 12→3 | 3 | 97.6628→99.9877 | 78.3797 | 86.9652→87.8749 |
| IoT23 | 354 | 1 | 0 | 0 | 100.0000 | 100.0000 | 100.0000 |
| Linux | 1254 | 29→47 | 8→2 | 1 | 99.9538→99.9995 | 99.2792 | 99.6154→99.6381 |
| OpenSSH | 198 | 11→12 | 1→0 | 1 | 99.9897→100.0000 | 99.9897 | 99.9897→99.9948 |
| UCI | 3284 | 1 | 0 | 0 | 100.0000 | 100.0000 | 100.0000 |
| Zookeeper | 1064 | 15→17 | 2→1 | 0→1 | 99.9969→99.9977 | 100.0000→99.9257 | 99.9985→99.9617 |
| **Overall** | 10412 | 100→152 | 24→6 | 5→6 | 99.5864→99.9996 | 99.2248→99.2234 | 99.4053→99.6100 |

### Additional rows

| Dataset | Rows | Groups | Mixed | Split | Precision% | Recall% | F1% |
|---|---:|---:|---:|---:|---:|---:|---:|
| UCI fresh | 4096 | 1 | 0 | 0 | 100.0000 | 100.0000 | 100.0000 |

Development kept all 1,070,795 true pairs while predicted pairs fell from 1,089,810 to 1,072,157 (1,100,665 reference pairs). Held-out true pairs fell from 6,701,934 to 6,701,838, with 6,754,290 reference pairs. **ZooKeeper lost 96 true pairs.** Its marker split one reference template, reducing F1 despite fewer merges. Linux development recall remains low. Similar anonymous input and marker changes still require review. The real-data precision gain primarily comes from separating header variants. Cross-fingerprint optional-key links are tested synthetically.

## Retention and layout inference

Arrows show latest → representative at equal capacity. Layout verdicts refer to the same stored v1 groups. I, A and S count inferred, ambiguous and insufficient groups. Distinct counts unique retained bodies. Profiles count different marker, type or layout combinations within each fingerprint. Labels count distinct (fingerprint, publisher label) pairs represented. Visible and Mixed count partitions and mixed partitions reconstructed from retained rows under the corresponding comparison rule. Their membership differs by policy. No group was evicted in either run.

### Development

| Dataset | I | A | S | Kept | Evicted | Distinct | Profiles | Labels | Visible | Mixed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Apache | 3 | 0 | 0 | 15 | 845 | 12→15 | 3 | 3 | 3 | 0 |
| HDFS | 4 | 1 | 1 | 17 | 436 | 17 | 7→8 | 7→8 | 6→8 | 1→0 |
| Hadoop | 0 | 16 | 11 | 77 | 352 | 77 | 37→45 | 39→46 | 27→45 | 8→1 |
| IoT23 | 0 | 1 | 1 | 6 | 92 | 6 | 2 | 2 | 2 | 0 |
| Linux | 11 | 2 | 19 | 81 | 665 | 81 | 46→52 | 56→57 | 32→52 | 9→3 |
| OpenSSH | 9 | 4 | 2 | 62 | 1221 | 62 | 15→16 | 15→16 | 15→16 | 0 |
| UCI | 1 | 0 | 0 | 5 | 802 | 5 | 1 | 1 | 1 | 0 |
| Zookeeper | 0 | 13 | 5 | 63 | 873 | 63 | 26→31 | 27→32 | 18→31 | 5→1 |
| **Overall** | 28 | 37 | 39 | 326 | 5286 | 323→326 | 137→158 | 150→165 | 104→158 | 23→5 |

### Held out

| Dataset | I | A | S | Kept | Evicted | Distinct | Profiles | Labels | Visible | Mixed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Apache | 3 | 0 | 0 | 15 | 1125 | 15 | 3 | 3 | 3 | 0 |
| HDFS | 7 | 0 | 0 | 32 | 1515 | 32 | 7→8 | 7→8 | 7→8 | 0 |
| Hadoop | 0 | 19 | 14 | 97 | 1474 | 97 | 40→60 | 40→61 | 33→60 | 5→1 |
| IoT23 | 0 | 1 | 0 | 5 | 349 | 5 | 1 | 1 | 1 | 0 |
| Linux | 8 | 7 | 14 | 71 | 1183 | 71 | 42→43 | 44→45 | 29→43 | 8→2 |
| OpenSSH | 5 | 3 | 3 | 34 | 164 | 34 | 12 | 12 | 11→12 | 1→0 |
| UCI | 1 | 0 | 0 | 5 | 3279 | 5 | 1 | 1 | 1 | 0 |
| Zookeeper | 0 | 11 | 4 | 52 | 1012 | 52 | 16→17 | 17 | 15→17 | 2→1 |
| **Overall** | 24 | 41 | 35 | 311 | 10101 | 311 | 122→145 | 125→148 | 100→145 | 16→4 |

### Additional rows

| Dataset | I | A | S | Kept | Evicted | Distinct | Profiles | Labels | Visible | Mixed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| UCI fresh | 1 | 0 | 0 | 5 | 4091 | 5 | 1 | 1 | 1 | 0 |

Retaining rarer profiles preserved more label evidence at the same capacity. It cannot make a singleton independent evidence, recover discarded records, or establish that all members of a family use the same semantics. In the synthetic duplicate burst, three slots preserved three distinct bodies including IPv6, compared with one under latest-only retention. The [seven-line fixture](../../datasets/samples/structural-variants.txt) gives four distinct related firewall bodies. Two include `note`, one empty. Two omit it. The authentication port conflict stays separate. Tests also cover misleading markers, non-transitive overlap, strict quoted delimiters, trailing cells and reordered keys.

## Mapping accuracy

Both original mapping benchmarks are unchanged. These are fixed labeled probes, independent of the new comparison. Rows show correct suggestions / wrong suggestions / missed eligible roles. An abstention-only result has undefined precision. The real-world study did not label mapping roles for Apache error logs, HDFS, Hadoop, Linux or ZooKeeper. No new role labels were assigned to the additional rows.

| Source | Unassisted before and after | Confirmed columns before and after |
|---|---:|---:|
| UCI, two overlapping probes | 0 / 0 / 5 | 5 / 0 / 0 |
| IoT-23 | 0 / 0 / 5 | 1 / 0 / 4 |
| OpenSSH | 0 / 0 / 6 | — |
| Shop combined HTTP | 0 / 0 / 2 | — |
| **Main totals** | **0 / 0 / 18** | **6 / 0 / 4** |
| Elastic example, separate | 0 / 0 / 3 | — |

The original main probes had 48 correct abstentions across 66 positions. Header-confirmed probes had 21 correct abstentions across 31 positions, 100% precision and 60% recall. The original approved explicit parsers still matched 3,638 regression rows and 4,784 earlier additional UCI rows exactly on scored fields. Synthetic Stage 4A and 4B checks returned 3 and 27 correct suggestions, 8 and 57 correct abstentions, with zero wrong or missed suggestions.

## Processing cost

One local Python 3.14.10 pass with `tracemalloc` enabled. Write covers SQLite retention and primary layout analysis. Compare covers rebuilding v1 fingerprints or secondary profiles and relationships on retained bodies. Peaks are traced Python allocations in KiB for each phase, excluding native SQLite allocations, source loading, HTTP, rendering and offline scoring. Totals sum times and take the largest dataset peak. Scheduling, tracing and cache warm-up affect the numbers. These are indicative costs only.

### Development

| Dataset | Write-ms | Peak-KiB | Compare-ms | Peak-KiB |
|---|---:|---:|---:|---:|
| Apache | 189→374 | 43→29 | 1.9→4.1 | 3→6 |
| HDFS | 116→204 | 36→40 | 5.4→6.5 | 7→14 |
| Hadoop | 144→189 | 47→40 | 16.1→19.4 | 11→51 |
| IoT23 | 38→106 | 27→47 | 1.8→5.4 | 3→21 |
| Linux | 208→329 | 28→37 | 13.7→17.4 | 11→55 |
| OpenSSH | 399→644 | 37→41 | 12.7→13.7 | 9→28 |
| UCI | 170→466 | 22→43 | 0.7→2.2 | 2→19 |
| Zookeeper | 237→511 | 37→47 | 12.7→22.0 | 9→35 |
| **Overall** | 1501→2823 | 47 | 65.1→90.9 | 11→55 |

### Held out

| Dataset | Write-ms | Peak-KiB | Compare-ms | Peak-KiB |
|---|---:|---:|---:|---:|
| Apache | 244→1040 | 30 | 2.5→5.1 | 3→6 |
| HDFS | 484→729 | 38→32 | 7.3→8.5 | 5→15 |
| Hadoop | 631→912 | 49→39 | 27.6→31.1 | 13→63 |
| IoT23 | 131→398 | 25→47 | 1.5→4.9 | 3→22 |
| Linux | 327→501 | 35→36 | 12.0→14.0 | 10→49 |
| OpenSSH | 59→81 | 38→37 | 6.9→7.9 | 6→18 |
| UCI | 699→1893 | 22→43 | 0.7→2.4 | 2→19 |
| Zookeeper | 293→496 | 25→45 | 11.1→15.7 | 8→34 |
| **Overall** | 2868→6050 | 49→47 | 69.5→89.6 | 13→63 |

### Additional rows

| Dataset | Write-ms | Peak-KiB | Compare-ms | Peak-KiB |
|---|---:|---:|---:|---:|
| UCI fresh | 818→2441 | 25→43 | 0.7→2.2 | 2→19 |

**Keep representative retention opt-in.** The extra work under the SQLite write lock is most expensive relative to latest-only on uniform data. Caching the previous bounded selection avoids repeated decoding of unchanged samples. Concurrent TCP and UDP regression tests check correctness under contention. They do not establish a sustained ingestion rate or loss guarantee.
