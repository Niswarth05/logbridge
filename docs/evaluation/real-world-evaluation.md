# Real-world and unseen format evaluation

Stage 7A · LogBridge 0.5.0.dev0 · 19 December 2026 · Baseline `ddc77fc2245f49ff3bfefda6762fb64b0acc72eb`

## Executive summary

**LogBridge recognized 4,614 of 4,615 in-scope records (99.98%) across the SSH and combined HTTP samples. It generated no usable parser directly from either unfamiliar tabular source.** These results measure different tasks. The first tests known grammars. The second requires the system to infer a structure, support a safe detector and map fields from retained observations.

- The main corpus contains **20,644 records from nine sources**, including logs from production and laboratory systems. A separate 10,000-line Apache example brings the total examined to 30,644. Its production origin is unverified.
- The built-ins rejected 16,030 main-corpus records. Of these, 16,029 were outside the supported grammars and one was an SSH attempt with unusual whitespace. No incorrect parser selections were observed against the study labels.
- All 5,612 discovery observations entered the unknown path. Of 104 fingerprints, 28 yielded an inferred layout. Twenty-nine grouped more than one reference label. A group should be reviewed before assigning a single meaning to its fields.
- Across 66 annotated native positions, automatic mapping suggested nothing, leaving 18 known roles unresolved. The other 48 abstentions were appropriate. The result is consistent with a mapper that requires explicit keys.
- **Only after a separate, human-designed conversion to named fields** did generation succeed. The two definitions normalized 3,638 held-out converted records with no mismatches on reviewed fields. That result cannot be applied to the original CSV or TSV.

The product code, detectors, normalization rules, registry and retention defaults were unchanged. No production parser was activated.

## OpenSSH maintenance replay

On 22 December 2026 we replayed the same pinned inputs with v0.5.0 (`0b6e068`) and `0.5.1.dev0`. The original Stage 7A measurements below remain historical. Use the [study commands](#reproduce-the-study) in each checkout with separate report paths.

Loghub OpenSSH row 189 (E10) has two spaces after `invalid user`. The former grammar expected exactly one. Parser `0.1.2` accepts runs of ASCII spaces and horizontal tabs at field boundaries. The retained raw line stays intact.

| Metric | v0.5.0 | 0.5.1.dev0 |
| --- | ---: | ---: |
| Exact in-scope SSH attempts | 518/519 | 519/519 |
| Matching present SSH values | 3,242/3,242 | 3,249/3,249 |
| Out-of-scope SSH records rejected | 1,481/1,481 | 1,481/1,481 |
| Supported SSH and combined HTTP records matched | 4,614/4,615 | 4,615/4,615 |
| Incorrect parser selections in the main corpus | 0 | 0 |

All 519 yearless SSH timestamps still produced warnings and no inferred UTC value. The SSH cohort covers password attempts. Public-key spacing is covered by synthetic regression tests. No claim about other SSH messages or real UFW compatibility follows from this replay.

## Reproduce the study

Use a source checkout with the baseline engine and the evaluation harness. The developer environment needs no additional packages. Review the source terms below before downloading. Run from the repository root.

```sh
.venv/bin/python -m benchmarks.real.acquire dist/real-data
make benchmark-real
make benchmark-real REAL_DATA=dist/real-data REAL_REPORT=dist/repeat.json
cmp dist/stage7a.json dist/repeat.json
```

Only the first command accesses the network. The [manifest](../../benchmarks/real/sources.json) pins the direct URL, byte length and full SHA-256 for each of 18 inputs, including the six annotation files and two license notices. The downloader refuses unexpected hashes and never replaces an existing local file. Supply another private directory to acquisition and `REAL_DATA` for an alternate location. Offline runs fail on missing or changed inputs. Keep the output outside that directory. The harness reads one named ZIP member without extracting files.

The JSON report includes partition hashes, per-field denominators, counts, rates and definition digests. It excludes record text, individual addresses, user names, sample IDs, event IDs and wall-clock times. SQLite stores are temporary. The synthetic unit tests in [test_real_benchmark.py](../../tests/test_real_benchmark.py) need no downloads. Keep the downloaded data and reports out of Git.

Two separate acquisitions, evaluated with Python 3.13.15 and 3.14.10, produced byte-identical aggregate JSON. The reference output SHA-256 is `ff3754e795edb65ed35ab945d660f9ebbf7e0510237b67065a540d0c08c0e2e0`. The SHA-256 over the ordered names and content hashes of the imported engine's Python modules is `9a96495a9bad1b518aae75c237cdfd0663f06335c05440e3b978b92f21404d45`. Compare that value when rerunning against a later checkout.

## Provenance and sampling

The checksum column shows the first twelve hexadecimal digits for the original data file or archive. Use the full [manifest checksums](../../benchmarks/real/sources.json) for validation. Discovery and held-out counts refer to parser development. Built-in evaluation uses every selected record.

| Original source | Available in file | Selected | Discovery | Held out | SHA-256 prefix |
|---|---:|---:|---:|---:|---|
| [Loghub Apache error](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/Apache) | 2,000 | 2,000 | 860 | 1,140 | c7efa3eb686e |
| [Loghub HDFS](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/HDFS) | 2,000 | 2,000 | 453 | 1,547 | 7c967000980c |
| [Loghub Hadoop](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/Hadoop) | 2,000 | 2,000 | 429 | 1,571 | 9ecaeb807d50 |
| [Loghub Linux](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/Linux) | 2,000 | 2,000 | 746 | 1,254 | b3e20bc1afe7 |
| [Loghub OpenSSH](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/OpenSSH) | 2,000 | 2,000 | 1,283 | 717 | 1e4912727fa8 |
| [Loghub ZooKeeper](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/Zookeeper) | 2,000 | 2,000 | 936 | 1,064 | e40e0af5ef9e |
| [UCI Internet Firewall Data](https://archive.ics.uci.edu/dataset/542/internet+firewall+data) | 65,532 | 4,096 | 807 | 3,284 | 9865aa2f47a2 |
| [IoT-23 benign capture 4-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-Honeypot-Capture-4-1/bro/) | 452 | 452 | 98 | 354 | aebe40ea0e03 |
| [Online Shop access logs](https://zenodo.org/records/18895701) | 178,939 | 4,096 | 0 | 4,096 | d60f8cf9a907 |
| **Main corpus** | | **20,644** | **5,612** | **15,027** | Five quarantined |
| [Elastic Apache combined example](https://github.com/elastic/examples/tree/6d86454ebb7a850bcd7e80abe86fe683370018a6/Common%20Data%20Formats/apache_logs) | 10,000 | 10,000 | 0 | 10,000 | f15c31e905f8 |

### Terms and attribution

- [Loghub](https://github.com/logpai/loghub) mixes laboratory and production logs. The [license](https://github.com/logpai/loghub/blob/dd61d0952749ee7963bde24220d1be5ede023033/LICENSE) allows research or academic work, requires preserving the notice with copies and requests attribution. Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu and Michael R. Lyu, *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics*, ISSRE 2023. Treat the samples as potentially unsanitized.
- [Internet Firewall Data, UCI Machine Learning Repository, 2019](https://doi.org/10.24432/C5131M) and Grzegorz Chodak, [Online Shop Server Logs for Bot Traffic and Web Usage Analysis (Dec 2025) Anonymized](https://doi.org/10.5281/zenodo.18895701), © 2026, use [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Retain attribution, link the license and identify changes. Shop IPs and user agents are pseudonymized, with URLs sanitized.
- Sebastian Garcia, Agustin Parmisano and Maria Jose Erquiaga, [IoT-23, 2020](https://doi.org/10.5281/zenodo.4743746). The [distribution index](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/) links [CC BY 2.0](https://creativecommons.org/licenses/by/2.0/). Credit the authors and identify adaptations. Only benign connection metadata was used.
- Elastic publishes the example under a repository with an [Apache 2.0 license](https://github.com/elastic/examples/blob/6d86454ebb7a850bcd7e80abe86fe683370018a6/LICENSE). Preserve applicable license, attribution and notice requirements. No independent claim about third-party data rights or production origin is made. No external dataset is redistributed here.

### Partition and reference policy

[Corpus construction](../../benchmarks/real/corpus.py) uses all six published 2k slices, excluding annotation CSVs from input counts. It checks line ID and content alignment for all 12,000 labels. It excludes Zeek comment headers and the UCI CSV header. The firewall sample takes the lowest 4,096 SHA-256 values of distinct lines. The shop sample takes the lowest 4,096 line hashes including repeated observations. Original line endings enter these hashes. The public slices, laboratory captures and hash sampling do not represent deployment prevalence.

The first hex digit of SHA-256 over `stage7a/<family>/<cluster>` assigns 0–7 to discovery and 8–f to evaluation. Loghub clusters use the case-folded publisher template with digit runs collapsed. UCI uses destination port and IoT-23 uses the unordered endpoint address pair. All eligible SSH attempts and combined HTTP inputs stay on the evaluation side. Cross-split whitespace-equivalent copies are removed. For UCI the comparison ignores both destination port columns, quarantining five additional near copies. An explicit global check also rejects exact overlapping bodies. These controls cannot prove that different sessions or templates are statistically independent.

Only discovery data enters registration. The harness freezes the selected definitions before running held-out tests. Mapping measurements on known SSH and HTTP grammars are separate diagnostic probes and never feed generation. No evaluation record or publisher template supplies a detection literal.

## Built-in parsers

[The scorer](../../benchmarks/real/metrics.py) counts a correct detector choice separately from producing an event. Exactness requires the expected types, selected field values, timestamp treatment and complete raw text. Rejection includes intentionally unsupported records. Wrong selections were zero for every row below.

| Native source | Input | In scope | Correct detector | Events | Exact events | Rejected | Warnings |
|---|---:|---:|---:|---:|---:|---:|---:|
| OpenSSH | 2,000 | 519 | 518 | 518 | 518 | 1,482 | 518 |
| Shop combined HTTP | 4,096 | 4,096 | 4,096 | 4,096 | 4,096 | 0 | 4,096 |
| Apache errors, HDFS, Hadoop, Linux, ZooKeeper | 2,000 each | 0 | 0 | 0 | 0 | 2,000 each | 0 |
| Firewall CSV | 4,096 | 0 | 0 | 0 | 0 | 4,096 | 0 |
| Zeek labeled TSV | 452 | 0 | 0 | 0 | 0 | 452 | 0 |
| **Main corpus** | **20,644** | **4,615** | **4,614** | **4,614** | **4,614** | **16,030** | **4,614** |
| Elastic example separately | 10,000 | 9,999 | 9,999 | 9,999 | 9,999 | 1 | 0 |

**OpenSSH.** Templates E1, E9 and E10 supply 1 accepted password, 383 failed password and 135 invalid-user password attempts. Token positions in the annotated message supply user, method, client endpoint and outcome independently of the parser. One E10 failed with extra internal whitespace. All 3,242 present-value comparisons on emitted events agreed. All 518 yearless timestamps remained unnormalized with warnings. There is no UTC ground truth for these times. The remaining 1,481 notices or unsupported messages were unknown. Public-key successes and real UFW behavior were untested.

**HTTP.** The independent reader separates three quoted fields, checks the request and numeric fields and converts dated offsets with Python's `strptime`. The shop slice passed 39,510 present-value checks and 4,096/4,096 UTC comparisons. Every client identifier was a pseudonym, retained as unmapped evidence with an IP warning. The original IP is unverifiable. Elastic passed 95,059 present-value checks and 9,999/9,999 UTC comparisons. One line had five quote characters and was rejected as incomplete. The combined parser's fixed Nginx source classification cannot establish the actual server vendor. Vendor identity is excluded from accuracy.

**Scoring correction.** The first scorer required every optional JSON key. It marked only 134 SSH and zero Elastic outputs exact. Inspection showed all discrepancies were omitted, absent optional values. The final scorer honors [event serialization](../../src/logbridge/event.py) for these keys while still requiring explicit core nulls. The JSON retains the original strict-key metric for comparison. Present-value counts exclude expected nulls and raw text, which is checked separately. Input selection, parser definitions and product behavior were unchanged. These annotations are source-based checks by the evaluator, without a second independent human review.

## Discovery, fragmentation and retention

Each family runs in its own store. The reference is the publisher's event ID within that family. For CSV and TSV, one documented schema per file is a coarse proxy. These two cases have no competing class, so their pair precision cannot measure resistance to merging. A fragmented label appears in multiple fingerprints. A mixed fingerprint holds multiple labels. This measures agreement with template distinctions, not semantic equivalence.

| Family | Unknown | Labels | Groups | Split labels | Mixed groups | Pair P / R (%) | Inferred / ambiguous / insufficient | Kept |
|---|---:|---:|---:|---:|---:|---|---|---:|
| Apache errors | 860 | 3 | 3 | 0 | 0 | 100 / 100 | 3 / 0 / 0 | 15 |
| HDFS | 453 | 6 | 6 | 1 | 2 | 95.98 / 99.99 | 4 / 1 / 1 | 17 |
| Hadoop | 429 | 53 | 27 | 0 | 9 | 95.67 / 100 | 0 / 16 / 11 | 77 |
| Linux | 746 | 70 | 32 | 1 | 10 | 93.83 / 65.18 | 11 / 2 / 19 | 81 |
| OpenSSH notices | 1,283 | 13 | 15 | 5 | 1 | 99.08 / 98.37 | 9 / 4 / 2 | 62 |
| ZooKeeper | 936 | 33 | 18 | 1 | 7 | 89.01 / 99.97 | 0 / 13 / 5 | 63 |
| UCI | 807 | 1 | 1 | 0 | 0 | 100 / 100 | 1 / 0 / 0 | 5 |
| IoT-23 | 98 | 1 | 2 | 1 | 0 | 100 / 97.96 | 0 / 1 / 1 | 6 |
| **Totals** | **5,612** | **180** | **104** | **9** | **29** | | **28 / 37 / 39** | **326** |

For each cell in the group × template contingency table, count unordered pairs using n(n−1)/2. The sum divided by same-group pairs gives precision, and divided by same-template pairs gives recall. Pooling within-family pairs over the six Loghub sources yields **97.50% precision and 96.14% recall**. Frequent templates and copies dominate. Despite this, 2,027 observations were in mixed groups, including 785 ZooKeeper records.

**Layout decisions after retention** · one block represents about two groups.

```text
Insufficient evidence   ████████████████████  39   37.5%
Ambiguous layout        ███████████████████   37   35.6%
Inferred layout         ██████████████        28   26.9%
```

The default five samples per group evicted 5,286 observations (94.19%). No family exceeded 128 groups. Repeating inference with the newest 16 per group gave the same status counts in every family. These are deterministic replay positions, with an artificial increasing clock used only to order SQLite writes. They say nothing about original reception times. A layout decision alone does not validate detection or field meaning.

## Field mapping

The [annotation rules](../../benchmarks/real/metrics.py) assign expected roles from external column order and message grammar. A positive label means a human with the source documentation can identify a role. A miss can be the safest automated outcome for an unlabeled field. Count each position once per case, taking the first 16 distinct records in fixed cohort order.

- Two SSH cases use E9 and E10. Count the result, client IP and client port. A yearless timestamp is ineligible for full calendar validation. User and method fall outside the nine mapping targets.
- Shop combined uses the status and bracketed timestamp. The masked client value is ineligible. Use [Apache's combined layout](https://httpd.apache.org/docs/current/en/logs.html#combined) for field order.
- The UCI header identifies the pre-NAT ports. The binary case accepts allow and deny. The mixed case starts with the one reset-both discovery record and adds 15 binary examples. Its action must remain unresolved. The two probes share these 15 examples within discovery and are correlated.
- The first seven [Zeek connection columns](https://docs.zeek.org/en/current/logs/conn.html) identify originator and responder IPs and ports, plus protocol. The connection UID and numeric epoch have no supported target in this probe. The labels describe the flow direction, without authenticating either endpoint.

| Target | Native correct / eligible | Named control correct / eligible |
|---|---:|---:|
| source_ip | 0 / 3 | 0 / 1 |
| destination_ip | 0 / 1 | 0 / 1 |
| source_port | 0 / 5 | 2 / 3 |
| destination_port | 0 / 3 | 2 / 3 |
| network_protocol | 0 / 1 | 1 / 1 |
| action | 0 / 1 | 1 / 1 |
| outcome | 0 / 2 | No case |
| http_status | 0 / 1 | No case |
| original_timestamp | 0 / 1 | No case |

| Probe | Positions | Correct | Wrong | Correct abstentions | Missed | Precision | Recall | Coverage |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Native main corpus | 66 | 0 | 0 | 48 | 18 | Undefined | 0% | 0% |
| Elastic example | 9 | 0 | 0 | 6 | 3 | Undefined | 0% | 0% |
| Named UCI and IoT-23 controls | 31 | 6 | 0 | 21 | 4 | 100% | 60% | 19.35% |

Precision divides correct suggestions by all suggestions. Recall divides correct suggestions by labeled positives. Coverage divides all suggestions by assessed positions. Wrong roles count as wrong suggestions and missed intended targets. No suggestions means undefined precision, represented by JSON null. The small, purposefully labeled set cannot estimate vendor-wide rates.

The **separate synthetic regressions** measured 3 correct and 8 correct abstentions for Stage 4A, and 27 correct and 57 correct abstentions for Stage 4B. Neither had wrong or missed suggestions. These fixtures exercise the supported vocabulary.

## Generation and historical workflow

The [workflow](../../benchmarks/real/workflow.py) chooses the most frequent discovery fingerprint per tabular source, breaking ties by group ID. It uses the five most recent retained observations and the real Studio services. The other unfamiliar families contain prose or service notices with no reviewed schema for generation. No hardcoded detector was added.

| Input | Discovery result | Human decisions | Held-out result |
|---|---|---|---|
| Native firewall CSV | One inferred 12-column group | Assigned two pre-NAT ports by position | Blocked by `insufficient_detection`. The variable first port provides no stable marker. |
| Native labeled Zeek TSV | Dominant layout ambiguous | No aligned source list for assignment | Blocked by `insufficient_evidence`. Tabs coexist with a space-separated label suffix. |
| Firewall named control | Inferred key-value layout | Accepted both port suggestions. Withheld the action because discovery also contains a reset verdict. | 3,284/3,284 detected, normalized and exact on both ports and raw text |
| Zeek named control | Inferred key-value layout | Accepted protocol. Manually assigned the four endpoint roles. | 354/354 detected, normalized and exact on all five fields and raw text |

The native failures have **no generated-parser test rate**. The built-ins identified neither native format. For the separate controls, the evaluator rewrote all 12 UCI headers as identifier-like keys and retained only the first seven Zeek columns with their original header names. Both use a single space between assignments and a final LF. Each conversion changes the evidence bytes. No received source file was overwritten. The controls test a known serializer with unseen values and cannot establish support for unknown serialization.

For both controls the reviewer policy supplies an ID, display name, network category, event type, source type and versions. It accepts the observed leading key and first eight available key boundaries at most. The program explicitly confirms those choices, runs Studio tests, approves and activates only in temporary databases. These are scripted operator decisions, with no independent human sign-off. No mappings were corrected after held-out scoring.

The frozen version 1.0.0 checked 6,568 firewall and 1,770 Zeek normalized field values. No warnings, incorrect parser selections or mismatches occurred. The generated detectors matched **0/21,743** unrelated held-out originals for UCI and **0/24,673** for Zeek, including the separate Elastic example. The two counts share controls. This easy negative set does not test lookalike vendor schemas.

For each converted source, both 1.0.0 and 1.1.0 passed five discovery tests. Version 1.1.0 changed the declared version only. Preview left each SQLite file unchanged. Confirmation stored five events per version per source, **20 verified digests**, 20 same-definition skips and 10 prior-event links. Checks covered source digest, sample and group, replay line and time, parser identity and digest, registry revision and batch. Rollback restored 1.0.0 and skipped all five earlier observations per source. All retained rows and prior event payloads and digests survived. This demonstrates historical processing of the **converted inputs**. Neither unmodified tabular source reached approval.

## Failure examples and priorities

The following are sanitized shape sketches. No source line is reproduced.

- `Failed password for invalid user  <name> from <address> port <number> ssh2` has two spaces before the name. One such labeled attempt missed detection.
- `<number>,<number>,<number>,<number>,<verdict>,…` has a repeatable layout but lacks a leading detector tag.
- `<epoch> TAB <uid> TAB … TAB <value>   <label>   <detail>` mixes separators.
- `"<request>" <status> <size> "<referer>" "<agent>` lacks a closing quote. Rejecting the partial example avoided a fabricated field.

The ranking is an engineering judgment. Counts overlap and represent exposure, not promised gains.

| Priority | Observed impact | Recommendation | Estimated complexity |
|---|---|---|---|
| 1 | 4,096 native firewall rows, one inferred CSV group, no safe detector | Support operator-confirmed positional schemas, explicit header binding and negative controls. Keep endpoint roles subject to review. | Medium |
| 2 | 29 mixed groups covering 2,027 discovery observations. Linux pair recall 65.18% | Compare stable service and message markers before merging. Measure optional-field variants against independent templates. | High |
| 3 | 37 ambiguous groups. Competing delimiters occurred in 59 groups including insufficient cases. Labeled Zeek affected all 452 inputs as a format. | Evaluate schema-aware CSV/TSV parsing, explicit suffixes, quoting and escaped delimiters. The combined HTTP parser already handled quoted values. No measured escaped-delimiter benefit. | Medium to high |
| 4 | 39 groups lacked independent evidence. Increasing the window to 16 changed no status counts. | Prefer distinct representatives and show an evidence shortfall. Avoid assuming a higher retention limit solves sparse evidence. | Medium |
| 5 | One SSH spacing miss in 519 attempts | Evaluate bounded whitespace handling against malformed and unrelated messages before broadening detection. | Low |
| Unranked | No labeled JSON, nested objects, RFC 5424 envelopes or multiline events. No isolated optional-field failure rate. | Obtain separate licensed corpora. Test nested path collisions, envelope provenance, optional positions and bounded multiline assembly. | Medium to high |

Vendor-specific support needs additional native samples, especially real UFW, firewall verdict vocabularies and similar-looking appliances. The present study cannot estimate accuracy on these families. All recommendations remain outside Stage 7A.
