# Database and ingestion performance

Stage 7B.2 · LogBridge 0.5.0.dev0 · 20 December 2026

**Start with 25 events or 10 ms for collectors.** On this workstation both transports handled the controlled 500 messages/s trials without application drops. UDP still lost records at higher load. For large regular files, opt into batching. Keep single writes for immediate publication. Budget for roughly 400 additional bytes per mixed event and a slower single-event write in exchange for faster investigation queries.

## Reproduce the comparison

The [original baseline](performance.md), runner, seed, input sizes and safety limits are unchanged. The baseline engine at `02307dd` also shipped in `896cdfb`. These measurements used the Stage 7B.2 working tree on that parent. Run in order on Linux from an editable install with the API and test extras, with the verified development corpus already available. Choose unused output directories.

```sh
make benchmark-performance PERF_ARGS='--sections parse registry --db-counts 1000 3000 --output dist/perf-optimized-parse'
make benchmark-performance PERF_ARGS='--sections storage retention real --db-counts 1000 3000 --output dist/perf-optimized-write'
make benchmark-performance PERF_ARGS='--sections live queries --db-counts 1000 3000 --output dist/perf-optimized-read'
.venv/bin/python -m benchmarks.optimization disk --output dist/perf-optimized-disk
.venv/bin/python -m benchmarks.optimization live --output dist/perf-optimized-delivery
```

The unchanged sweep completed 72/72 cases. The baseline completed 70 and stopped escalation on both transports before 1,000/s. The parser-only command supplied a different unused database-count option. All actual case names, counts and relevant settings matched. Each case uses one warm-up and three measured trials. The same Ryzen AI 7 350 workstation ran CPython 3.14.10, SQLite 3.54.1 and Kali Linux on ext4/NVMe. Traffic stayed on 127.0.0.1 and all writes used disposable databases. No tuning of the host, synchronous setting or kernel queues. This shared workstation had normal scheduling and caching. Some supplemental traffic overlapped the offline Chromium regression. The original sweep and disk supplement preceded final defensive checks for ignored writes and replacement updates. Treat narrow differences as run variation.

Arrows compare medians before and after. Changes use unrounded values. Slash-separated timings are nearest-rank **p50/p95/p99 in milliseconds**, taking the median of each percentile across trials. CPU includes process threads. Peak resident memory includes interpreter, prepared inputs and earlier work in the worker. The supplements use one process per section, so use the original isolated workers for memory comparisons. Raw reports stay outside Git.

## Transaction boundaries

- `parse --db` defaults to one row. For regular files choose `--batch-size 1..100` and `--flush-ms 1..1000`. A batch starts its monotonic deadline at the first staged event. The file loop checks between records, publishes at EOF and before rejection diagnostics, and flushes around 8 MiB of ASCII-escaped JSON. A single larger event is written alone. In-memory staging holds no SQLite lock.
- UDP and TCP share the same writer with defaults 25 and 10 ms. The processing queue remains 256 messages and the default payload limit is 8 KiB. TCP still blocks offers when full. UDP counts each failed offer. The writer also flushes before refreshing the registry, recording a heartbeat or retaining an unknown. A timer bounds the wait for more input. Queue residence, scheduling, processing, locks and storage can all extend end-to-end latency.
- Each flush acquires `BEGIN IMMEDIATE` on the existing writer connection. SQLite commits the exact JSON, SHA-256 and search projection together. Live batches include transport bytes, observations, session links and the session counter checkpoint. Only after commit does the CLI print those payloads or the collector advance its in-memory accepted count. No second serialization. Browser imports and historical reprocessing keep their original atomic boundaries. Unknown retention remains a separate transaction per eligible rejection.
- Any failed transaction stops the writer without automatic replay. Check saved IDs before retrying after interrupted output. Previously committed data survives. SIGINT and SIGTERM stop new collector reads and drain complete messages already admitted, including complete frames in the current TCP chunk. Abrupt death can lose the queue, partial frames and the entire staged batch. Unread socket bytes have no persistence guarantee. Neither transport provides exactly-once delivery.
- At each snapshot, received equals accepted plus rejected plus pending plus dropped. The CLI and collection APIs expose queue drops and failed persistence as subsets of dropped. The latter counts the entire failed event batch. Remaining abandoned messages are unattempted. Unknown-retention errors stop collection with a database diagnostic and the unrecognized input stays rejected. Historical sessions show zero for unavailable subsets. If final status cannot be saved, the last checkpoint may show pending work and eventually become stale. It cannot reveal subsequent network losses.

## Durable ingestion

The unchanged workload uses one durable transaction per input, including automatic parsing, serialization and hashing. File and active commit timers start after serialization. Transport includes serialization and the provenance writes. Growth excludes initial schema. All 36,000 measured events were reconciled by input sequence, ID, parser and digest, including registration and transport metadata where applicable.

| Path | Rows | Events/s | Change | Old commit ms | New commit ms | Growth B/row | CPU s | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| file | 1000 | 325 → 231 | -28.8% | 2.46/3.52/33.65 | 3.23/5.18/34.32 | 1413 → 1819 | 0.289 → 0.607 | 30.7 → 31.8 |
| active | 1000 | 340 → 328 | -3.4% | 2.51/3.58/4.64 | 2.65/3.73/4.63 | 1073 → 1372 | 0.224 → 0.523 | 33.5 → 33.4 |
| transport | 1000 | 200 → 269 | +34.7% | 3.29/8.92/36.38 | 3.52/4.84/6.06 | 2011 → 2400 | 0.430 → 0.703 | 31.5 → 32.1 |
| file | 3000 | 268 → 241 | -10.1% | 2.76/4.57/33.81 | 3.25/4.87/16.18 | 1417 → 1823 | 0.761 → 2.138 | 32.4 → 32.6 |
| active | 3000 | 301 → 249 | -17.3% | 2.34/3.87/33.10 | 3.33/4.91/14.73 | 1075 → 1374 | 0.799 → 1.933 | 35.1 → 34.5 |
| transport | 3000 | 257 → 218 | -15.0% | 3.16/4.74/34.03 | 3.83/5.54/33.21 | 2017 → 2414 | 1.224 → 2.151 | 32.1 → 32.4 |

At 3,000 rows the indexed single-write paths regressed by 10–17%. File growth increased 28.6%, transport growth 19.7%. Transaction and page-update costs dominate these runs. The 1,000-row transport result went in the other direction. Avoid inferring a universal rate from small runs.

### Separate write experiments

The [supplement](../../benchmarks/optimization.py) uses the same seed 73 mixed generator and a new database for each 1,000-event run after a 100-row warm-up. It includes automatic processing and digest creation, excludes stdout, and times the entire flush from lock acquisition through commit. The size is a cap with a 10 ms timer. Small numbers of large batches make p99 especially noisy.

| Mode and cap | Events/s [min–max] | vs indexed-1 | Batch ms | CPU s | Closed B | Open WAL B |
|---|---:|---:|---:|---:|---:|---:|
| indexed-1 | 308 [201–329] | +0.0% | 2.76/3.73/4.78 | 0.603 | 1843200 | 0 |
| indexed-10 | 1,172 [632–1,549] | +281.0% | 5.57/27.96/36.48 | 0.200 | 1839104 | 0 |
| indexed-25 | 3,042 [2,382–3,145] | +888.6% | 6.88/9.15/9.38 | 0.127 | 1843200 | 0 |
| indexed-50 | 5,160 [5,058–5,232] | +1577.0% | 7.19/8.33/8.70 | 0.095 | 1839104 | 0 |
| indexed-100 | 6,808 [6,031–7,362] | +2112.7% | 8.74/13.01/13.01 | 0.083 | 1830912 | 0 |
| legacy-25 | 4,471 [4,142–4,596] | +1353.0% | 3.72/5.55/5.90 | 0.082 | 1421312 | 0 |
| uncached-25 | 2,740 [2,524–2,826] | +790.5% | 7.75/9.69/11.73 | 0.156 | 1830912 | 0 |
| wal-25 | 5,320 [5,170–5,391] | +1629.0% | 2.64/4.19/9.76 | 0.099 | 1839104 | 4255992 |
| wal-1 | 1,000 [938–1,098] | +225.1% | 0.70/1.56/2.85 | 0.270 | 1835008 | 4161232 |

At 25, batching reached 9.89× the indexed single-write rate within this experiment. The legacy control uses the original three-column insert with digest. Adding the projection, triggers and indexes together cost 32.0% of that control's throughput and 421,888 bytes in the median closed file (+29.7%). With the same connection per stream, Python's default 128-statement cache delivered 11.0% more throughput than disabling it at 25. There is no per-row reconnect or new pool. A 5,000 ms SQLite busy timeout remains in force. A released lock permits progress, while timeout rolls the batch back and surfaces the error.

WAL at 25 improved throughput by 74.9% over DELETE at 25 with synchronous FULL. It also left a roughly 4 MiB write-ahead log open before closing. WAL persists in the file and changes backup, checkpoint and read-only sidecar requirements. Only the disposable WAL arms switch journal mode. LogBridge leaves the user's choice intact. The measured default is DELETE with FULL and 4 KiB pages. Event writers enable foreign keys. Verification and integrity checks remain enabled in the experiments.

## Loopback collection

The original two-second steps offer 10% malformed traffic. A/R/D are aggregate accepted, rejected and dropped over three trials. The peak queue is the maximum observed depth. Committed/s is the median accepted count divided by elapsed time within each trial, including wait and shutdown. Sent and observed counts matched at every measured step.

| Input/s | Old A/R/D | New A/R/D | Peak queue | Committed/s | Change | CPU s | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| udp 10 | 54/6/0 | 54/6/0 | 1 → 1 | 8.8 → 8.5 | -3.4% | 0.036 → 0.048 | 37.1 → 36.7 |
| udp 100 | 540/60/0 | 540/60/0 | 1 → 15 | 83.9 → 82.3 | -1.9% | 0.167 → 0.226 | 37.5 → 37.8 |
| udp 500 | 2494/274/232 | 2700/300/0 | 256 → 6 | 246.9 → 415.6 | +68.3% | 0.391 → 0.530 | 39.9 → 41.2 |
| udp 1000 | skipped | 5312/591/97 | — → 256 | 821.1 | — | 0.617 | 42.1 |
| tcp 10 | 54/6/0 | 54/6/0 | 2 → 2 | 8.5 → 8.5 | +0.2% | 0.037 → 0.050 | 36.3 → 36.8 |
| tcp 100 | 540/60/0 | 540/60/0 | 13 → 11 | 84.4 → 84.2 | -0.2% | 0.167 → 0.295 | 37.0 → 37.9 |
| tcp 500 | 2700/300/0 | 2700/300/0 | 256 → 71 | 294.1 → 445.8 | +51.6% | 0.455 → 0.517 | 40.1 → 41.0 |
| tcp 1000 | skipped | 5400/600/0 | — → 16 | 895.2 | — | 0.657 | 41.9 |

At 500/s UDP recovered 206 valid events and rejected 26 more malformed records which previously never reached parsing. TCP finished faster as its backlog shrank. At 1,000/s UDP dropped 0, 0 and 97 messages, including nine malformed inputs in the last trial. TCP lost none. No queue enlargement was used.

### Post-commit latency and sustained trials

The original live probe timestamps return from each save. With batching this occurs inside the transaction, so its new per-event timings cannot represent durable delivery. The separate probe timestamps return from the actual batch commit, checks each admitted sequence against saved rows, verifies digests and transport evidence, and includes the bounded admission wait and final drain in the denominator. It compares p50 with the original single-write baseline only for matching rates and durations. Each case warms up for one second at 100/s. An early experimental stop immediately after sending could interrupt TCP while bytes were still unread. That run failed reconciliation and is excluded. The corrected probe waits up to five seconds for offers, as the original harness does.

Each case name gives transport, offered messages/s, duration in seconds and records per burst. U counts unobserved sends. The 1,250/s stress case is separately labeled **all valid** so a target above 1,000 committed/s can be tested. The other cases retain the malformed tenth. Drain includes any wait after the send window.

| Transport-rate-seconds-burst | Committed/s [min–max] | A/R/D/U | Commit ms | Send to commit ms | Δ p50 | Drain ms |
|---|---:|---:|---:|---:|---:|---:|
| udp-10-2-1 | 9 [9–9] | 54/6/0/0 | 4.56/161.50/161.50 | 79.45/172.16/172.16 | +173.6% | 42.1 |
| udp-100-2-1 | 82 [79–82] | 540/60/0/0 | 4.23/6.30/148.54 | 14.00/96.08/158.16 | +335.9% | 198.0 |
| udp-500-2-1 | 419 [407–426] | 2700/300/0/0 | 7.68/8.81/9.63 | 15.86/24.91/27.00 | -93.6% | 148.3 |
| udp-1000-2-1 | 809 [807–845] | 5400/600/0/0 | 8.58/10.34/10.98 | 17.49/27.11/29.29 | — | 225.1 |
| udp-500-10-1 | 441 [440–441] | 13500/1500/0/0 | 7.93/9.05/10.62 | 17.11/26.16/28.98 | — | 209.5 |
| udp-500-2-100 | 419 [409–421] | 2700/300/0/0 | 8.84/112.63/121.30 | 112.15/150.81/162.25 | — | 147.0 |
| udp-1250-5-1 | 1,187 [1,059–1,217] | 17856/0/894/0 | 10.00/35.21/69.98 | 23.95/249.67/299.58 | — | 136.5 |
| tcp-10-2-1 | 8 [8–8] | 54/6/0/0 | 7.49/100.80/100.80 | 28.80/111.43/111.43 | -4.9% | 196.2 |
| tcp-100-2-1 | 84 [83–84] | 540/60/0/0 | 4.10/5.26/140.56 | 14.04/98.40/148.43 | +307.2% | 155.3 |
| tcp-500-2-1 | 446 [446–446] | 2700/300/0/0 | 7.78/8.93/9.89 | 16.15/28.31/80.90 | -96.0% | 17.9 |
| tcp-1000-2-1 | 891 [890–893] | 5400/600/0/0 | 8.81/10.60/36.98 | 18.39/36.89/55.99 | — | 19.3 |
| tcp-500-10-1 | 444 [442–445] | 13500/1500/0/0 | 7.82/9.21/11.71 | 17.08/26.17/47.36 | — | 142.0 |
| tcp-500-2-100 | 427 [426–433] | 2700/300/0/0 | 8.05/101.39/106.97 | 102.36/139.85/149.66 | — | 108.2 |
| tcp-1250-5-1 | 1,243 [1,179–1,245] | 18750/0/0/0 | 10.63/35.35/68.91 | 22.52/249.87/286.00 | — | 27.4 |

Each transport committed 13,500 and rejected 1,500 across the three ten-second trials at 500/s, with zero application drops. Bursts of 100 at the same average rate also avoided drops, but raised median end-to-end latency to 112 ms UDP and 102 ms TCP. At 100/s p50 rose from about 3 to 14 ms on both transports. At 10/s there are only 18 valid observations per run and large outliers. Use a size of one for latency-sensitive low-volume streams and measure on the target disk.

With all-valid input at 1,250/s both median rates exceeded 1,000 committed/s including drain. TCP committed all 18,750. UDP lost 0, 173 and 721 to the application queue. Even at 1,000/s the two sweeps disagree on whether UDP lost traffic. Treat 500/s per single loopback sender as a tested starting point, monitor pending work and drops, and prefer TCP under backpressure. These trials establish no lossless UDP rate or combined capacity for competing writers.

## Search and dashboard

`event_search` is a rebuildable, narrow SQLite table keyed by event ID. It holds the original search predicate types, a warning flag and the same normalized UTC sort key as the JSON fallback. `EXPLAIN QUERY PLAN` tests exercise the production SQL. Recent and time-range pages use `event_by_time`. Parser, source IP and HTTP equality filters use `event_by_parser_id`, `event_by_source_ip` and `event_by_http_status` respectively. The latter three partial indexes omit null keys. All four include descending time and ascending ID and avoid a temporary sort for those probes. Only the returned page needs full payloads. Unknown times remain last and are excluded from bounded time searches.

Destination IP, event type, ports, protocol, category, action and outcome stay in the projection. There is no dedicated index for each low-selectivity or unmeasured filter. The existing reprocessing primary key starts with batch ID. Aggregations use one read snapshot, grouped counts and a narrow totals scan. No cross-request statistics cache needs invalidation. This still costs work proportional to the database for some filters, deep offsets and full summaries.

On the first writable initialization the schema, missing keys and indexes are built in one transaction. Plan for disk space and writer contention on large archives. Older clients can still insert into `events` without a Python function. Triggers invalidate affected projection keys on direct inserts, updates and deletes, including both sides of key replacements. A read snapshot checks table presence and row counts. An absent or incomplete projection selects the original JSON path until a writer fills the gaps. Counts rely on the projection being maintained exclusively by LogBridge. They do not detect deliberate changes to the derived table. SHA-256 verification always uses the exact saved event. Read-only operations never backfill, repair digests or rewrite history.

Per operation, 100 observations per trial, 25-row pages plus total. The API uses FastAPI TestClient through response serialization, excluding network and browser rendering. All requests use a warmed fixture as in the original harness. Columns show percentile triples and the relative p50 change.

### 1,000 events

| Operation | Old direct | New direct | Δ p50 | Old API | New API | Δ p50 |
|---|---:|---:|---:|---:|---:|---:|
| recent | 2.70/5.05/5.46 | 0.43/0.62/0.66 | -84.1% | 5.11/6.34/8.36 | 2.92/3.70/4.00 | -42.9% |
| pagination | 3.94/5.94/7.69 | 0.44/0.73/0.78 | -88.9% | 6.39/9.30/11.38 | 3.13/4.26/4.55 | -51.1% |
| parser | 2.03/2.66/4.15 | 0.45/0.57/0.76 | -77.6% | 4.50/5.63/6.19 | 2.90/3.52/4.11 | -35.6% |
| source | 2.56/3.76/5.22 | 0.45/0.68/0.82 | -82.4% | 4.88/6.41/9.10 | 2.99/4.18/4.53 | -38.7% |
| http | 2.83/5.11/5.60 | 0.44/0.67/0.72 | -84.4% | 5.04/6.87/8.08 | 2.90/3.76/4.48 | -42.6% |
| failure | 2.09/3.11/4.26 | 0.70/1.00/1.07 | -66.7% | 4.19/6.49/7.32 | 3.30/4.54/4.92 | -21.2% |
| combined | 2.94/5.59/5.92 | 0.60/0.79/1.06 | -79.5% | 5.13/7.79/8.82 | 3.16/4.14/4.46 | -38.3% |
| stats | 4.40/8.13/8.51 | 0.90/1.41/1.55 | -79.4% | 6.20/8.89/10.70 | 2.98/3.65/4.22 | -52.0% |
| inspect | 0.10/0.25/0.31 | 0.26/0.49/0.55 | +164.1% | 1.23/2.15/2.46 | 2.71/3.77/4.52 | +120.9% |
| verify | 0.13/0.22/0.34 | 0.27/0.33/0.52 | +105.0% | 1.02/1.59/2.00 | 2.04/2.43/2.80 | +99.2% |
| groups | 0.17/0.26/0.42 | 0.38/0.69/0.75 | +124.5% | 0.96/1.60/1.81 | 2.09/2.91/3.58 | +117.3% |
| analysis | 0.26/0.31/0.42 | 0.57/0.91/1.03 | +124.0% | 1.21/1.86/2.22 | 2.76/3.38/3.94 | +128.5% |
| suggestions | 0.32/0.35/0.43 | 0.69/1.08/1.17 | +117.5% | 1.20/1.65/1.82 | 3.04/4.26/4.58 | +152.5% |

### 3,000 events

| Operation | Old direct | New direct | Δ p50 | Old API | New API | Δ p50 |
|---|---:|---:|---:|---:|---:|---:|
| recent | 7.49/9.42/11.97 | 0.29/0.66/0.87 | -96.1% | 10.57/11.67/12.53 | 1.77/2.68/3.98 | -83.3% |
| pagination | 14.71/16.95/20.54 | 0.30/0.52/0.95 | -98.0% | 17.80/19.23/27.49 | 1.84/3.48/3.79 | -89.7% |
| parser | 6.06/8.29/11.65 | 0.32/0.57/0.91 | -94.7% | 8.94/10.45/12.12 | 1.76/3.16/3.70 | -80.3% |
| source | 7.99/9.84/13.36 | 0.27/0.71/0.84 | -96.6% | 11.27/12.89/13.95 | 1.39/2.60/3.26 | -87.7% |
| http | 8.13/11.68/14.12 | 0.28/0.70/0.79 | -96.5% | 11.13/13.69/19.28 | 1.40/3.09/3.73 | -87.4% |
| failure | 6.46/8.41/11.35 | 1.00/1.97/2.16 | -84.5% | 9.21/10.43/11.62 | 2.62/5.19/6.10 | -71.6% |
| combined | 8.35/10.10/11.72 | 0.58/0.96/1.42 | -93.0% | 11.30/13.18/15.63 | 1.72/3.42/3.74 | -84.8% |
| stats | 16.76/19.95/23.65 | 1.16/2.08/2.78 | -93.1% | 19.06/20.84/24.00 | 2.74/4.40/5.25 | -85.6% |
| inspect | 0.10/0.13/0.16 | 0.12/0.37/0.47 | +17.2% | 1.00/1.74/1.88 | 1.12/2.29/2.80 | +11.7% |
| verify | 0.10/0.12/0.21 | 0.12/0.31/0.53 | +26.0% | 0.84/1.10/1.50 | 0.87/1.46/2.49 | +2.7% |
| groups | 0.17/0.36/0.44 | 0.19/0.23/0.24 | +8.9% | 1.03/1.72/1.87 | 1.04/1.55/1.76 | +1.2% |
| analysis | 0.27/0.55/0.64 | 0.30/0.68/1.05 | +11.7% | 1.22/2.02/2.45 | 1.30/3.33/3.71 | +7.3% |
| suggestions | 0.31/0.62/0.83 | 0.35/1.05/1.17 | +11.9% | 1.23/2.20/2.81 | 1.61/3.38/3.60 | +30.3% |

The complete query workload used 7.894 → 4.968 CPU seconds and 70.0 → 64.4 MiB peak at 1k, 18.854 → 3.234 CPU seconds and 72.1 → 66.0 MiB at 3k. The small lookup, integrity and discovery probes regressed, especially in the 1k run. These paths did not receive the search optimization. Their absolute timings also varied across database sizes. The experiment cannot isolate host variation from schema-open overhead.

## Representative retention

The first six rows are on-disk synthetic rejections. The last two are the same 5,612 development zero matches from eight datasets in memory, without tracing. A per-writer least-recently-used cache now holds up to 256 value-free shapes across interleaved groups, keyed by group and SHA-256 of the body without the terminator. The writer still reads current sample IDs, bytes and order to make the deterministic choice. Cache entries cannot restore evicted evidence.

| Policy | Rows | Inputs/s | Change | CPU s | Peak MiB | Kept/distinct/profiles |
|---|---:|---:|---:|---:|---:|---:|
| disabled | 1000 | 205,009 → 159,943 | -22.0% | 0.005 → 0.006 | 30.5 → 30.6 | 0/0/0 |
| latest | 1000 | 270 → 311 | +15.5% | 0.338 → 0.491 | 30.5 → 30.6 | 5/3/1 |
| representative | 1000 | 308 → 253 | -17.9% | 0.390 → 0.583 | 30.5 → 30.6 | 5/5/3 |
| disabled | 3000 | 223,038 → 172,653 | -22.6% | 0.013 → 0.017 | 30.5 → 30.6 | 0/0/0 |
| latest | 3000 | 297 → 254 | -14.6% | 1.038 → 1.621 | 30.5 → 30.6 | 5/2/1 |
| representative | 3000 | 306 → 286 | -6.7% | 1.143 → 1.540 | 30.5 → 30.6 | 5/5/3 |
| latest | 5612 | 33,314 → 33,576 | +0.8% | 0.169 → 0.167 | 77.0 → 77.2 | 326/323/137 |
| representative | 5612 | 16,141 → 18,147 | +12.4% | 0.348 → 0.309 | 77.2 → 77.4 | 326/326/158 |

Profile reconstructions fell from 16,405 to 5,584 (−66.0%). The untraced representative writer fell from 348 to 309 ms (−11.1%), or 2.06× → 1.85× the latest writer. The traced write plus analysis took 1,120 → 1,007 ms. Both policies retained 326 and evicted 5,286 in the replay. Representative still covered 158 profiles. The cache helped interleaved evidence. It did not speed up the single-group disk workload, where each retained rejection still requires a transaction.

## Parsing and registry selection

Only schema v1 detectors with a mandatory literal prefix and unchanged detection and partial-recognition methods can be pruned. Bucket by prefix length, test every matching prefix including nested ones, and keep every other detector. More than eight distinct lengths falls back to scanning. Built-in-only selection remains unchanged. Hits, misses and last custom matches use the indicated number of additional parsers. The table shows the large parser cases and the entire registry sweep.

| Workload | Rows | Records/s | Change | CPU s | Peak MiB |
|---|---:|---:|---:|---:|---:|
| ufw | 100,000 | 73,958 → 70,875 | -4.2% | 1.351 → 1.410 | 55.6 → 55.3 |
| ssh | 100,000 | 137,172 → 133,716 | -2.5% | 0.729 → 0.748 | 50.7 → 50.9 |
| nginx | 100,000 | 107,177 → 104,711 | -2.3% | 0.933 → 0.955 | 53.9 → 54.0 |
| auto | 100,000 | 58,990 → 61,797 | +4.8% | 1.694 → 1.619 | 55.6 → 55.7 |
| mixed | 100,000 | 59,096 → 59,549 | +0.8% | 1.691 → 1.680 | 53.5 → 53.5 |
| v1 | 100,000 | 92,189 → 91,942 | -0.3% | 1.084 → 1.088 | 48.0 → 47.8 |
| csv | 100,000 | 87,691 → 89,605 | +2.2% | 1.140 → 1.116 | 51.0 → 50.2 |
| tsv | 100,000 | 87,138 → 89,030 | +2.2% | 1.147 → 1.124 | 50.7 → 50.8 |
| active | 100,000 | 52,018 → 50,115 | -3.7% | 1.922 → 1.996 | 51.5 → 51.2 |
| unknown | 100,000 | 343,334 → 338,925 | -1.3% | 0.291 → 0.295 | 44.3 → 44.2 |
| malformed | 100,000 | 344,444 → 339,071 | -1.6% | 0.290 → 0.295 | 43.1 → 43.0 |
| mixed | 1,000,000 | 57,644 → 57,633 | -0.02% | 17.342 → 17.346 | 276.9 → 276.6 |
| hit-0 | 10,000 | 57,857 → 58,208 | +0.6% | 0.173 → 0.172 | 30.7 → 30.5 |
| miss-0 | 10,000 | 348,418 → 345,786 | -0.8% | 0.029 → 0.029 | 30.4 → 30.6 |
| hit-5 | 10,000 | 58,588 → 57,701 | -1.5% | 0.171 → 0.173 | 30.6 → 30.6 |
| miss-5 | 10,000 | 269,184 → 328,713 | +22.1% | 0.037 → 0.030 | 30.4 → 30.6 |
| custom-5 | 10,000 | 71,254 → 66,469 | -6.7% | 0.140 → 0.150 | 30.4 → 30.6 |
| hit-10 | 10,000 | 55,532 → 56,549 | +1.8% | 0.180 → 0.177 | 30.4 → 30.6 |
| miss-10 | 10,000 | 229,733 → 324,030 | +41.0% | 0.044 → 0.031 | 30.4 → 30.6 |
| custom-10 | 10,000 | 64,797 → 72,996 | +12.7% | 0.154 → 0.137 | 30.4 → 30.6 |
| hit-25 | 10,000 | 52,802 → 57,166 | +8.3% | 0.189 → 0.175 | 30.6 → 30.7 |
| miss-25 | 10,000 | 159,641 → 321,605 | +101.5% | 0.063 → 0.031 | 30.4 → 30.6 |
| custom-25 | 10,000 | 59,878 → 64,313 | +7.4% | 0.167 → 0.155 | 30.4 → 30.6 |
| hit-50 | 10,000 | 51,131 → 60,952 | +19.2% | 0.196 → 0.164 | 30.7 → 31.0 |
| miss-50 | 10,000 | 105,116 → 329,580 | +213.5% | 0.095 → 0.030 | 30.4 → 30.6 |
| custom-50 | 10,000 | 56,732 → 61,860 | +9.0% | 0.176 → 0.162 | 30.4 → 30.6 |

At 50 definitions the miss path improved 213.5%. Five-definition custom hits regressed 6.7%. The million-row mixed stream was effectively unchanged (−0.02%). Its prepared million-row input contributes to the worker peak.

## Correctness checks and limits

The regression suite exercises held locks, SQLite page-limit exhaustion, ignored inserts, failures during provenance writes, pending counter visibility, concurrent readers and writers, simultaneous collectors, signal drains and process death inside the second batch. Restart checks the committed prefix, digest, stored bytes, links, SQLite integrity and foreign keys before resuming. Historical fixture tests compare exact JSON and digests across migration, original filters, timestamps and read-only database bytes. Registration, activation, reprocessing, browser import and offline dashboard workflows use the same event store.

Both CPython 3.13.15 and 3.14.10 passed 744 tests each. The latter reported one Starlette TestClient deprecation warning. Ruff lint and formatting passed. Chromium passed with external requests blocked. The mapping benchmarks retained 3 correct assignments and 8 correct abstentions in the first set, 27 and 57 in the advanced set, with no wrong suggestions or misses. The Stage 7A main, native, semantic and structural reports agreed across interpreters and with the baseline on all non-resource measures excluding the engine checksum.

Results describe one workstation and short, single-sender loopback trials. No power-cut test, external traffic, multi-hour soak or large-archive migration timing was performed. A process kill exercises SQLite recovery within the running OS. It cannot establish physical storage behavior under power failure.
