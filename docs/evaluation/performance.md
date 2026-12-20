# Performance and resource baseline

Stage 7B.1 · LogBridge 0.5.0.dev0 · Measured 19 December 2026, verified 20 December 2026 · engine `02307dd1cc36c369fb4237da71867f32bc1b9c9e`

**SQLite persistence dominated ingestion on this machine.** Auto parsing sustained 57,644 mixed records/s over a million inputs. At 3,000 inputs the file path saved 268 events/s, including serialization, SHA-256 and one durable transaction per event. The transport writer saved 257/s including payload and session evidence. These are different workloads. Use the loopback measurements below for delivery behavior.

## Reproduce

Run from the checkout on Linux using an editable installation with the API and API test extras. See the [setup guide](../../README.md#measure-local-performance). The three commands reproduce the measured sections in order. Choose unused output names on a repeat. A plain `make benchmark-performance` runs all sections serially. `make benchmark-performance-quick` uses 1,000 parser inputs, 100 database records and 10 messages/s, omitting the full corpus replay.

```sh
make benchmark-performance PERF_ARGS='--sections parse registry --output dist/perf-baseline-parse'
make benchmark-performance PERF_ARGS='--sections storage retention real --db-counts 1000 3000 --output dist/perf-baseline-write'
make benchmark-performance PERF_ARGS='--sections live queries --db-counts 1000 3000 --output dist/perf-baseline-read'
.venv/bin/python -m benchmarks.performance --help
.venv/bin/python -m pytest -q tests/test_performance_harness.py
```

The [runner](../../benchmarks/performance/__main__.py) creates a fresh output directory and checkpoints `results.json` after each case. It records configuration, host, engine commit, per-run numeric observations, and min/median/max by metric. Inspect `failed` and `skipped` before comparing reports. Worker errors fail the command. A resource skip is recorded separately. No log content, event JSON, profile dump or external dataset is exported. For another comparison use the same machine, filesystem, power supply conditions, interpreter, workloads and seed. Compare ranges as well as medians. Keep the raw aggregate reports outside Git.

| Environment | Observed value |
|---|---|
| System | Kali Linux, x86-64, kernel 7.2.15+kali-amd64, glibc 2.43 |
| CPU | AMD Ryzen AI 7 350, 8 physical cores, 16 logical CPUs available by affinity |
| Memory and storage | 14,089 MiB available at parsing startup, 58,148 MiB free on ext4 on nonrotating NVMe with 512-byte logical and physical sectors |
| Runtime | CPython 3.14.10, SQLite 3.54.1 |
| SQLite | DELETE journal, synchronous 2 (FULL), 4,096-byte pages, cache_size −2,000, temp_store 0, busy timeout 5,000 ms. Foreign keys default off and enabled by collector and unknown writers. |

### Measurement and safety rules

- One fresh worker per case. One unscored warm-up then three measured runs, seed 73. Seed determines synthetic sequence text, mixed rotation and read probe order. Normal UUIDs and processing clocks remain live. The performance figures use 3.14. Compatibility tests use both supported interpreters.
- Inputs are prepared before parsing. Each record passes through the real parser with selection and body checks. Timers exclude generation, file reads, output, serialization and storage unless the section includes them. Per-record µs is elapsed time divided by inputs. Parsing uses up to 200 warm-up inputs. Reported rates are medians of trial rates. Ranges show minimum to maximum.
- Wall time uses a monotonic high-resolution clock. CPU seconds include user and system time across process threads. RSS is Linux worker high water at the end of the measured interval, including interpreter, imports, prepared inputs and earlier work in the same worker. It cannot isolate incremental parser memory. A larger preloaded input raises RSS even for streaming code.
- Fresh temporary directories inside the chosen output directory keep disk tests on its filesystem. A parent cleans workers' scratch files even on timeout. Defaults allow 300 seconds per case, 1,024 MiB address space and 256 MiB per file. Each case checks for 256 MiB of memory beyond the cap and 1,024 MiB free disk beyond three file caps. Separate conservative input and database projections can skip large cases. These guards use host availability and do not reserve resources or predict competing workloads.
- Change limits with `--timeout`, `--memory-mib`, `--file-mib` and `--reserve-mib`. Use increasing `--counts`, `--db-counts` and `--rates` lists, `--duration` in seconds, `--seed`, `--observations` and `--repetitions`. There is no host or input database option. Use `--data` for a previously acquired Stage 7A directory. A missing dataset skips that section. A failed manifest check stops that worker.
- Shared workstation with normal OS caching, no CPU pinning, frequency control, cache flush or filesystem tuning. No isolated disk or power-loss test. Short jobs, background activity, device writeback and run order can affect the ranges. All performance figures below are measurements, with no extrapolated capacities.

## Parsing

Throughput in records/s. The final four columns describe the 100,000-record case. CPU is process seconds, RSS is MiB. Auto UFW uses the same input as explicit UFW. Mixed auto rotates the three built-ins. A malformed UFW marker without assignments must fail after selection. An unknown must produce the distinct zero-match exception.

| Path | 1k | 10k | 100k median [range] | Wall s | CPU s | µs/row | RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| UFW | 53,598 | 73,542 | 73,958 [73,622–74,267] | 1.352 | 1.351 | 13.52 | 55.6 |
| SSH | 127,778 | 138,069 | 137,172 [135,785–138,532] | 0.729 | 0.729 | 7.29 | 50.7 |
| Nginx | 106,818 | 109,287 | 107,177 [106,426–107,596] | 0.933 | 0.933 | 9.33 | 53.9 |
| Auto UFW | 61,513 | 58,164 | 58,990 [58,689–59,085] | 1.695 | 1.694 | 16.95 | 55.6 |
| Mixed auto | 58,116 | 58,718 | 59,096 [58,825–60,006] | 1.692 | 1.691 | 16.92 | 53.5 |
| Declarative v1 | 91,219 | 94,112 | 92,189 [92,031–92,564] | 1.085 | 1.084 | 10.85 | 48.0 |
| CSV v2 | 89,913 | 90,346 | 87,691 [87,069–87,981] | 1.140 | 1.140 | 11.40 | 51.0 |
| TSV v2 | 87,857 | 87,098 | 87,138 [86,948–87,459] | 1.148 | 1.147 | 11.48 | 50.7 |
| Registered auto | 49,937 | 52,707 | 52,018 [51,913–52,631] | 1.922 | 1.922 | 19.22 | 51.5 |
| Unknown | 349,761 | 348,419 | 343,334 [338,932–343,548] | 0.291 | 0.291 | 2.91 | 44.3 |
| Malformed | 346,432 | 336,816 | 344,444 [343,238–344,734] | 0.290 | 0.290 | 2.90 | 43.1 |

Only the representative mixed stream runs above 100,000 to bound the default sweep. At **1,000,000** it reached **56,801–58,068 records/s**, median 57,644, 17.348 s wall, 17.342 s CPU, 17.35 µs/row and 276.9 MiB peak RSS. Schema v1 uses the synthetic lab firewall. V2 uses six columns with quoted delimiters and required endpoint mappings. The registered case uses real discovery, test, approval, activation and a pinned selection, checking definition digest and revision. Setup is untimed. Different grammars and mapped fields preclude attributing the entire difference to schema version or registration.

### Registry scaling

10,000 records per trial. Distinct validated schema v1 prefixes load before timing. Automatic detection checks every candidate. Each cell gives median records/s and µs/input, including normalization on hits. The custom match uses the final loaded prefix. The built-in and zero-match controls are identical across sizes.

| Custom definitions | UFW hit | Last custom hit | Miss |
|---:|---:|---:|---:|
| 0 | 57,857 / 17.28 | — | 348,418 / 2.87 |
| 5 | 58,588 / 17.07 | 71,254 / 14.03 | 269,184 / 3.72 |
| 10 | 55,532 / 18.01 | 64,797 / 15.43 | 229,733 / 4.35 |
| 25 | 52,802 / 18.94 | 59,878 / 16.70 | 159,641 / 6.26 |
| 50 | 51,131 / 19.56 | 56,732 / 17.63 | 105,116 / 9.51 |

The miss path also checks for incomplete formats. Its average cost grew 3.3×. This trial stays below the 64-definition ceiling. Expensive overlapping flow detectors and registry loading are outside this measurement.

## SQLite ingestion

Each trial starts with a new on-disk database after a separate warm-up of 100 records. Rate includes auto parsing, production JSON serialization, SHA-256 and one transaction per event. File and active commit clocks cover `insert_event` including hashing. Transport clocks cover `save_udp_event` including serialization, payload bytes, peer metadata and session link. The transport case uses the UDP storage call directly without a socket. The active parser processes a different, shorter format. Its sizes include event-level definition digest and revision. Setup, registration, session start/stop and verification are outside the rate timer.

| Path | Rows | Events/s [range] | Wall / CPU s | RSS MiB | Commit p50 / p95 / p99 ms |
|---|---:|---:|---:|---:|---:|
| File | 1,000 | 325 [224–352] | 3.082 / 0.289 | 30.7 | 2.46 / 3.52 / 33.65 |
| Active | 1,000 | 340 [334–340] | 2.945 / 0.224 | 33.5 | 2.51 / 3.58 / 4.64 |
| Transport | 1,000 | 200 [187–237] | 5.005 / 0.430 | 31.5 | 3.29 / 8.92 / 36.38 |
| File | 3,000 | 268 [246–283] | 11.192 / 0.761 | 32.4 | 2.76 / 4.57 / 33.81 |
| Active | 3,000 | 301 [284–306] | 9.971 / 0.799 | 35.1 | 2.34 / 3.87 / 33.10 |
| Transport | 3,000 | 257 [231–266] | 11.676 / 1.224 | 32.1 | 3.16 / 4.74 / 34.03 |

Logical file bytes after close. Growth subtracts the initialized database, including any approval or session setup. Bytes/event uses growth. Median sizes vary slightly with UUID index page splits. No journal, WAL or SHM remained at any post-close snapshot. These zero-byte sidecar totals do not measure transient journal writes, physical allocation or write amplification.

| Path | Rows | Final bytes | Growth bytes | Bytes/event |
|---|---:|---:|---:|---:|
| File | 1,000 | 1,425,408 | 1,413,120 | 1,413 |
| Active | 1,000 | 1,171,456 | 1,073,152 | 1,073 |
| Transport | 1,000 | 2,068,480 | 2,011,136 | 2,011 |
| File | 3,000 | 4,263,936 | 4,251,648 | 1,417 |
| Active | 3,000 | 3,321,856 | 3,223,552 | 1,075 |
| Transport | 3,000 | 6,107,136 | 6,049,792 | 2,017 |

The automated audit reconciled **36,000 measured writes** by sequence, normalized parser ID and version, stored event ID and an independent SHA-256 of the exact stored JSON. Active rows had the expected digest and revision. Transport rows had matching payloads, observation metadata and session links. SQLite integrity and foreign key checks passed. No durability setting changed.

## Unknowns and retention cost

Identical synthetic Syslog-like streams have one primary fingerprint, three possible emitters and repeated bodies. Line numbers distinguish repeated observations. All modes include auto rejection. Enabled policies run the unmodified writer with 128 groups and five observations per group. The table counts surviving distinct bodies and structural profiles separately. Each case peaked at 30.5 MiB RSS. Disabled left the initial 12,288-byte event database unchanged. Both writers reached 45,056 bytes, including schema and indexes. No groups were evicted.

| Policy | Inputs | Inputs/s [range] | Wall / CPU s | Kept / evicted | Distinct / profiles |
|---|---:|---:|---:|---:|---:|
| Disabled | 1,000 | 205,009 [156,537–233,466] | 0.005 / 0.005 | 0 / 0 | 0 / 0 |
| Latest | 1,000 | 270 [208–297] | 3.707 / 0.338 | 5 / 995 | 3 / 1 |
| Representative | 1,000 | 308 [259–340] | 3.249 / 0.390 | 5 / 995 | 5 / 3 |
| Disabled | 3,000 | 223,038 [219,421–223,170] | 0.013 / 0.013 | 0 / 0 | 0 / 0 |
| Latest | 3,000 | 297 [283–337] | 10.097 / 1.038 | 5 / 2,995 | 2 / 1 |
| Representative | 3,000 | 306 [288–326] | 9.791 / 1.143 | 5 / 2,995 | 5 / 3 |

Enabled policies have overlapping disk throughput ranges. The higher representative median here cannot establish a speed advantage. It consumed more CPU. Each retained sample was checked against its input line and SHA-256. Rejected records never contributed to normalized event throughput.

### Why Stage 7A.2 took longer

The [original comparison](structural-groups.md#development) recorded 1.501 → 2.823 s with allocation tracing enabled. The [replay](../../benchmarks/performance/profile.py) verifies the pinned files and uses the same 5,612 development zero matches from eight datasets in separate in-memory databases. It runs the original traced write plus primary analysis, an independent untraced writer with integrity checks, then a separate cProfile pass. One full warm-up precedes three trials. Source loading, offline scoring and secondary inspection are excluded from the original write timer.

| Measurement | Latest | Representative |
|---|---:|---:|
| Original timer, ms [range] | 596 [594–614] | 1,120 [1,117–1,134] |
| Untraced writer, ms [range] | 168 [167–176] | 348 [345–348] |
| Untraced inputs/s | 33,314 | 16,141 |
| CPU s / worker peak MiB | 0.169 / 77.0 | 0.348 / 77.2 |
| Kept / evictions | 326 / 5,286 | 326 / 5,286 |
| Distinct bodies / profiles | 323 / 137 | 326 / 158 |
| Profile total ms | 377 | 858 |
| Limit enforcement, cumulative ms | 50 | 518 |
| Fingerprint, cumulative ms | 243 | 260 |

The traced ratio reproduced at **1.88×** despite different absolute times. The separate writer showed **2.06×** wall time. Most of the profiled increase occurred under limit enforcement. Representative trimming ran 5,612 times and consumed 485 ms cumulatively. It reads a bounded window, hashes prior bodies, consults the previous window's cache and rebuilds unseen shapes. The 16,405 calls to `describe` cost 319 ms, including 2,409 `_row` calls at 149 ms. Selection itself took 48 ms across 5,286 calls. The same 5,612 primary fingerprints ran under both policies. Nested times overlap and must not be added. Profiling affects absolute times. These observations explain extra work without attributing the historical wall-clock difference to a specific disk or CPU.

## Live collection

One synthetic loopback sender per trial on 127.0.0.1, ephemeral listener, default 256-message queue, TCP newline frames or individual UDP datagrams. Each two-second step followed a warm-up of at most 20 messages. Every tenth input is deliberately malformed. The remaining records rotate UFW, SSH and Nginx. Benchmark-only wrappers observe queue depth just after offer and the return from the production save call. The sender timestamps each unique payload before sending. A bounded receive wait of up to five seconds precedes signaling shutdown. Drain includes receiver polling, remaining queue work and session finalization.

Counts below sum three runs. Every attempted message was sent and seen by the application. The unobserved count (sent minus received) was zero throughout. All accepted sequences were found exactly once, with correct digests, payloads, sender port, transport, receiver timestamps and session. Persisted counters agreed with the receivers. Queue peak is the highest observed in any trial.

| Transport | Target/s | Attempted / sent / received | Accepted / committed | Rejected | Queue drops | Peak |
|---|---:|---:|---:|---:|---:|---:|
| UDP | 10 | 60 / 60 / 60 | 54 / 54 | 6 | 0 | 1 |
| UDP | 100 | 600 / 600 / 600 | 540 / 540 | 60 | 0 | 1 |
| UDP | 500 | 3,000 / 3,000 / 3,000 | 2,494 / 2,494 | 274 | 232 | 256 |
| TCP | 10 | 60 / 60 / 60 | 54 / 54 | 6 | 0 | 2 |
| TCP | 100 | 600 / 600 / 600 | 540 / 540 | 60 | 0 | 13 |
| TCP | 500 | 3,000 / 3,000 / 3,000 | 2,700 / 2,700 | 300 | 0 | 256 |

| Transport | Target/s | Send → commit p50 / p95 / p99 ms | Receive wait ms | Drain ms | CPU s | RSS MiB |
|---|---:|---:|---:|---:|---:|---:|
| UDP | 10 | 29.04 / 111.68 / 111.68 | <0.1 | 37 | 0.036 | 37.1 |
| UDP | 100 | 3.21 / 4.26 / 4.87 | <0.1 | 145 | 0.167 | 37.5 |
| UDP | 500 | 248.11 / 1,323.97 / 1,335.02 | <0.1 | 1,240 | 0.391 | 39.9 |
| TCP | 10 | 30.29 / 107.43 / 107.43 | <0.1 | 114 | 0.037 | 36.3 |
| TCP | 100 | 3.45 / 4.77 / 6.40 | <0.1 | 133 | 0.167 | 37.0 |
| TCP | 500 | 399.94 / 732.87 / 760.87 | 64.9 | 962 | 0.455 | 40.1 |

Latencies summarize committed messages only. The 10/s points have just 18 commits per trial and unstable tails. The sender achieved the requested rates to within 0.1/s. At 500/s UDP dropped 177, 0 and 55 messages respectively, including 26 malformed inputs that never reached the parser. TCP had 22, 18 and 232 offers outstanding at the end of the send window. It needed time after sending to finish. Neither result establishes steady-state 500/s capacity.

**Skipped both 1,000/s steps.** Stop escalation when at least half of trials at the previous step show unobserved sends, application drops, more than max(2, 5% of sends) outstanding offers, or queue occupancy of at least 80% throughout the final tenth of offers. Two UDP and three TCP trials met this rule. No external traffic, multi-client load or lossy-network simulation. Loopback cannot establish network reliability or sender authenticity.

## Search and dashboard API

One verified, untimed fixture load per database size, in a single event transaction. Both contain a balanced mix of the three built-ins and the same four discovery groups with eleven observations. Event pages include 25 rows and a total. Pagination starts halfway through the database. Combined filtering uses UFW, its source IP and block action. Structural analysis and suggestions use the three retained firewall observations, two distinct.

The direct call uses the production read function. The API clock covers a same-process FastAPI TestClient GET through receipt of the response body. It includes routing, conversion and response serialization. The direct event lookup reads the stored payload, while the API also checks related provenance. Response decoding and comparison are outside each latency clock. Each pair runs direct first, so the API may benefit from warmed pages. Probe order is shuffled by seed. Group listing uses the existing summary cache. No browser rendering, network transit or Uvicorn scheduling is included. Offline Chromium was a separate functional check.

Each cell gives **p50 / p95 / p99 in milliseconds**. Take nearest ranks from 100 observations per operation per trial and report the median of each percentile across three trials. With 100 inputs p99 is the second slowest observation. Do not treat it as a production tail bound.

| Operation | Direct 1k | API 1k | Direct 3k | API 3k |
|---|---:|---:|---:|---:|
| Event statistics | 4.40 / 8.13 / 8.51 | 6.20 / 8.89 / 10.70 | 16.76 / 19.95 / 23.65 | 19.06 / 20.84 / 24.00 |
| Recent events | 2.70 / 5.05 / 5.46 | 5.11 / 6.34 / 8.36 | 7.49 / 9.42 / 11.97 | 10.57 / 11.67 / 12.53 |
| SSH parser | 2.03 / 2.66 / 4.15 | 4.50 / 5.63 / 6.19 | 6.06 / 8.29 / 11.65 | 8.94 / 10.45 / 12.12 |
| Source IP | 2.56 / 3.76 / 5.22 | 4.88 / 6.41 / 9.10 | 7.99 / 9.84 / 13.36 | 11.27 / 12.89 / 13.95 |
| Authentication failure | 2.09 / 3.11 / 4.26 | 4.19 / 6.49 / 7.32 | 6.46 / 8.41 / 11.35 | 9.21 / 10.43 / 11.62 |
| HTTP 403 | 2.83 / 5.11 / 5.60 | 5.04 / 6.87 / 8.08 | 8.13 / 11.68 / 14.12 | 11.13 / 13.69 / 19.28 |
| Combined | 2.94 / 5.59 / 5.92 | 5.13 / 7.79 / 8.82 | 8.35 / 10.10 / 11.72 | 11.30 / 13.18 / 15.63 |
| Halfway page | 3.94 / 5.94 / 7.69 | 6.39 / 9.30 / 11.38 | 14.71 / 16.95 / 20.54 | 17.80 / 19.23 / 27.49 |
| Inspect by ID | 0.10 / 0.25 / 0.31 | 1.23 / 2.15 / 2.46 | 0.10 / 0.13 / 0.16 | 1.00 / 1.74 / 1.88 |
| Verify digest | 0.13 / 0.22 / 0.34 | 1.02 / 1.59 / 2.00 | 0.10 / 0.12 / 0.21 | 0.84 / 1.10 / 1.50 |
| Unknown groups | 0.17 / 0.26 / 0.42 | 0.96 / 1.60 / 1.81 | 0.17 / 0.36 / 0.44 | 1.03 / 1.72 / 1.87 |
| Structure | 0.26 / 0.31 / 0.42 | 1.21 / 1.86 / 2.22 | 0.27 / 0.55 / 0.64 | 1.22 / 2.02 / 2.45 |
| Mapping suggestions | 0.32 / 0.35 / 0.43 | 1.20 / 1.65 / 1.82 | 0.31 / 0.62 / 0.83 | 1.23 / 2.20 / 2.81 |

The paired read workload comprised 15,600 measured calls. A trial of 2,600 calls including correctness checks took a median 7.81 s wall / 7.89 s CPU with 70.0 MiB peak RSS at 1k and 18.77 s wall / 18.85 s CPU with 72.1 MiB at 3k. Query time grew most for statistics and deeper pages. Direct inspection and verification stayed near 0.1 ms. The discovery group count was fixed, so this does not test growth in retained groups.

Median API time in ms, one block per ms rounded to nearest.

```text
Statistics    1k  ██████                6.20
              3k  ███████████████████  19.06
Halfway page  1k  ██████                6.39
              3k  ██████████████████   17.80
Recent page   1k  █████                 5.11
              3k  ███████████          10.57
Verify        1k  █                     1.02
              3k  █                     0.84
```

## Ranked opportunities for a future comparison

These are hypotheses for controlled experiments. No production optimization or schema change was made.

| Rank and evidence | Potential benefit | Complexity / regression risk | Integrity conditions |
|---|---|---|---|
| 1. Per-record persistence. At 3k, file ingestion spent 0.76 CPU seconds over 11.19 wall seconds. Collector queues filled at 500/s. | High for ingestion. Compare small bounded transactions against the current one-event baseline. | High / high. The acknowledgement point, shutdown drain and failure scope could change. | Keep FULL durability, event digest, provenance and session link atomic. Never report acceptance before commit. Explicitly test rollback, crash recovery and retries. |
| 2. Statistics and ordered searches. The current paths group JSON repeatedly and compute timestamp keys at read time. | High for repeated dashboard reads. Compare indexed derived fields, time ordering and fewer aggregate scans. | High / medium. Extra write cost, migration and pagination semantics. | Preserve original bytes, null timestamps, stable ID ties and counts. Validate derived data against old and new events. |
| 3. Representative retention. Repeated shape construction dominated the additional profiled work. | Medium for CPU-bound discovery. Measure a bounded cache across more than the last window. | Medium / medium. Memory, cache invalidation and eviction decisions. | Scope by fingerprint rules and body identity. Require identical sample selection, accounting and source hashes. |
| 4. Detector fan-out. A 50-definition miss took 9.51 µs. | Medium for unknown-heavy parsing, small beside durable writes. Evaluate an exact prefix shortlist. | Medium / high. Broad or incomplete detectors can be excluded incorrectly. | Preserve all matches, ambiguity, partial-record handling and registry revision semantics. Never use first match wins. |

Larger queues alone would defer saturation and increase waiting time. The first comparison should keep the queue at 256, run the same rate staircase and compare committed counts, tail latency and drain time alongside throughput.

## Verification record

The three baseline reports cover 70 completed cases with three measured trials each and two saturation skips. Across 7,320 loopback attempts, 6,382 events committed, 706 records were rejected and 232 were dropped at the UDP queue. No other discrepancy was detected. The quick preset completed all 34 cases separately and is excluded from these numbers.

- Python 3.13.15 and 3.14.10 each passed 716 tests including 38 harness checks. Python 3.14 emitted the existing Starlette TestClient/httpx deprecation warning.
- Ruff lint and format checks passed. The existing Chromium regression passed with external requests blocked.
- Synthetic mapping benchmarks retained 3 and 27 correct suggestions, 8 and 57 correct abstentions respectively, with zero wrong suggestions or misses.
- The main, native and semantic real-world reports matched the Stage 7A.3 artifacts byte for byte on both interpreters. All structural non-resource metrics matched. The original [source and sampling terms](real-world-evaluation.md#provenance-and-sampling) still apply.
