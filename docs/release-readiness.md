# Local release readiness

**20 December 2026 · Stage 7C.1 · 0.5.0.dev0 on abfb0ad**

The following measurements describe the pre-release build. The [v0.5.0 release notes](release-notes.md) and [changelog](../CHANGELOG.md) describe the final package. Historical benchmark versions identify the builds actually tested.

## Verification

| Check | Local result |
|---|---|
| Complete Linux suites with API extras | CPython 3.13.15 and 3.14.10 each passed 772 tests. Each emitted one Starlette TestClient deprecation warning. |
| Style and historical compatibility | Ruff lint and formatting passed. The focused legacy, migration, registration, activation and reprocessing selection passed 47 tests. |
| [Mapping labels](candidate-mapping.md) | Stage 4A produced 3 correct suggestions and 8 correct abstentions. Stage 4B produced 27 and 57 respectively. Neither set had a wrong suggestion or missed positive. These are synthetic labels. |
| External evaluation | All eight reports across both interpreters matched prior results after excluding engine identity, timings and memory counters. The verified local datasets stayed outside Git and both packages. |
| Offline Chromium | External requests blocked. Live sources recorded 5 received, 4 accepted, 1 rejected and 0 dropped. Imports, discovery, draft checks, version switching and restart passed. Eight derived events verified, four duplicates skipped and the original ten events and twelve observations stayed intact. |
| [Documentation walkthrough](demo.md) | The independent demo began with 14 events and 11 retained observations. The HTTP 403 filter returned one event. Six validated roles led to an inactive definition. Explicit activation followed by reprocessing added three events. A second preview skipped all three. Original digests and observations were unchanged. |
| Documentation review | Checked relative links, section references and screenshot paths. Rendered all eight Mermaid diagrams locally. Selected [twelve lossless WebP captures](screenshots.md) from synthetic sessions. |

Reproduce the [known-format study](evaluation/real-world-evaluation.md), [native columns](evaluation/native-columns.md), [structural comparison](evaluation/structural-groups.md) and [semantic probes](evaluation/semantic-mapping.md#offline-reproduction) separately from CI. Of 20,644 records, 4,615 were in scope and 4,614 matched exactly. Three small column probes supported ten correct suggestions with confirmed labels and none without them. Manual decisions are separate from both results.

## Packaging and installation

Built a source distribution from the reviewed file set and a universal Python wheel from that archive. Both passed strict Twine checks. Checked the source manifest and compared all 78 installed application files against the checkout, including dashboard assets, offline Swagger UI, license and notices. No databases, external logs, environments, benchmark results or private paths were required. The source archive also carries documentation, scripts, test fixtures and benchmarks.

Four fresh non-editable wheel installs passed `pip check` and the [installed-command checks](../scripts/check_install.py) outside the checkout. Each Python version ran both the standard-library CLI alone and the API extra. Each profile stored four events, found the single 403, retrieved exact JSON and verified all four digests. Both API installs served health, statistics, event searches, dashboard, Swagger UI and local JavaScript over loopback. The [quickstart](quickstart.md) source install, parser examples and separate offline wheelhouse install also passed.

The workflow grants read-only repository contents access, uses pinned action commits and omits private datasets and long benchmarks. YAML, matrix and shell syntax were checked locally. For subsequent remote results see [GitHub Actions](https://github.com/Niswarth05/logbridge/actions). See [contributor checks](../CONTRIBUTING.md#verification).

## Dependency audit and repository review

On the review date, experimental `uv audit` 0.13.13 checked the resolved API and test profiles using the installed version pins. It reported 24 packages audited per Python profile, zero vulnerabilities and zero adverse statuses. An isolated npm audit of `swagger-ui-dist@5.36.0` reported zero findings. Verified the archive integrity against the lock and [vendor record](../src/logbridge/swagger_ui/VENDOR.md) and compared six distributed files byte for byte. Preserve the Apache-2.0 license, NOTICE and bundled component notices.

These are point-in-time advisory and file comparisons. They exclude OS packages, interpreter, SQLite, build tools and a complete independent inventory of embedded JavaScript. Review [deployment guidance](../SECURITY.md) and the [defensive review](security/security-review.md) before use.

Reviewed reachable Git history, annotated tags and intended files for private paths, credential patterns, keys and generated artifacts. Reviewed synthetic examples and image contents separately. No application secrets were identified. Pattern checks cannot prove their absence. The publication review below covers historical identity metadata.

## Performance comparison

Compared with [Stage 7B.2](evaluation/performance-optimization.md#reproduce-the-comparison) on the same Linux workstation using CPython 3.14.10, seed 73, one warm-up and three measured trials. The initial runner stopped with exit 143 during live testing. Kept the 62 completed non-live, non-query cases and reran all ten live and query cases. All 72 case keys matched the baseline, with three runs each. The separate disk and delivery experiments completed 9 and 14 cases respectively. Use the linked commands with new output directories. Raw results remain local.

| Workload | Stage 7B.2 | Current |
|---|---:|---:|
| Mixed parse, 1 million inputs, records/s | 57,633 | 56,843 |
| Built-in hit with 50 custom parsers, records/s | 60,952 | 54,467 |
| Indexed write, single event, events/s | 308 | 232 |
| Indexed write, cap 25, events/s | 3,042 | 3,762 |
| Combined API search, 3,000 rows, p50 ms | 1.719 | 2.251 |
| UDP burst of 100 at 500/s, delivery p95 ms | 150.81 | 208.65 |
| TCP equivalent, delivery p95 ms | 139.85 | 137.54 |

The main 1,000/s trials accepted 5,400 and rejected the intended 600 per transport, with no drops. Earlier UDP dropped 97. In the separate ten-second 500/s trials each transport accepted 13,500 and rejected 1,500 without drops. At 1,250/s for five seconds with all-valid input, each accepted all 18,750 across three trials. Earlier UDP accepted 17,856 and dropped 894. No loss was observed in these repeats. Short loopback runs cannot guarantee delivery. Single writes, combined search and UDP burst latency were worse in this comparison. Browser testing overlapped part of the initial run and shared-host timing varied.

### Recheck of the 50-parser result

The [earlier 7.3% slowdown](security/security-review.md) **did not reproduce consistently**. The separate historical runs above differed by −10.64%. To control for run order, alternated the engine from `6a72584` and the current engine for 12 pairs using the same [registry worker](../benchmarks/performance/parsing.py). Each side ran in a fresh process with the source location checked, 200 warm-up inputs and three 10,000-record `hit-50` trials. The median of each side’s trial medians was 57,565 and 57,864 records/s respectively. The median paired change was +0.91%, ranging from −4.54% to +9.85%, with five slower pairs. This evidence does not establish a repeatable penalty or a speedup.

## Migration readiness

Created five events with the tagged v0.4.0 code and ran the [documented backup](../SECURITY.md#back-up-and-restore). Read-only search left the snapshot byte-identical. On a separate copy the first writer migrated the search projection and added four Nginx events. All nine verified, including the five unchanged JSON and digest pairs. Restoring the backup to a fresh directory recovered exactly the original five. SQLite integrity and foreign-key checks passed. Allow time and free space for the first write. Follow the [upgrade rehearsal](release-notes.md#upgrade-rehearsal) before touching a working database. An in-place downgrade was not tested.

## Publication review — 21 December 2026

- The owner approved [Apache-2.0](../LICENSE) for LogBridge. [NOTICE](../NOTICE) identifies the bundled Swagger UI assets. The original vendor license and notices remain in the package. External evaluation datasets remain separate.
- The publication repository uses the owner's GitHub no-reply address. This changed all 16 historical commit IDs and the four annotated tag object IDs. Commit contents, messages, names, dates, ancestry and historical tag names were preserved. No signed commits or tags were present. The report references below the repository root use public commit IDs where applicable. Older snapshots may contain pre-publication identifiers.
- The original history stays private. Use a fresh clone of the [public repository](https://github.com/Niswarth05/logbridge) for development. Never merge a private pre-publication branch into it. See the [security guide](../SECURITY.md) for responsible disclosure.

## Documented limitations

The declared Python minimum is 3.11. This run covered Linux 3.13 and 3.14 only. Real UFW validation remains pending. Unlabeled roles require review, known grammars exclude some SSH notices and discovery can evict evidence. The local API assumes a trusted workstation. Syslog is plaintext. Stored digests do not authenticate devices or resist coordinated replacement. These results imply no production or security certification.

## Future enhancements

Extend the interpreter matrix, address the test-client warning, expand independent field labels and run longer controlled trials for burst latency, single writes and filtered search. Evaluate authenticated transport and storage protection separately.
