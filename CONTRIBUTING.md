# Contributing to LogBridge

Start with a small, reproducible case. Use synthetic records and keep any real evidence on the machine where it was collected. Contributions are covered by the [Apache License 2.0](LICENSE) unless explicitly stated otherwise. Submit only work you have permission to contribute and retain relevant third-party notices.

## Development setup

Use a source checkout on Linux. Choose Python 3.13 or 3.14 for the current test matrix. Install the API and test extras to run the full suite. Set VS Code's interpreter to `.venv/bin/python`.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev,api,api-test]'
python -m pip check
make test
make lint
```

The `api-test` extra includes HTTPX for direct ASGI requests and HTTPX2 for current Starlette TestClient versions. Refresh the extras with the install command above if Starlette warns about its HTTPX fallback.

`make install` installs the smaller editable development profile with pytest and Ruff. API tests can skip when their dependencies are missing. For a second interpreter use a separate virtual environment and set `VENV` on each Make invocation.

## Find the relevant code

| Path | Responsibility |
|---|---|
| `src/logbridge/parsers/`, `event.py`, `normalization.py` | Detection, extraction, source-independent fields and typed conversion |
| `cli.py`, `collector.py`, `tcp_*.py` under `src/logbridge/` | File and transport input, framing and shutdown |
| `storage.py`, `event_index.py`, `search.py` | Exact serialized events, transaction-owned projections and read snapshots |
| `unknown_*.py`, `mapping_*.py`, `parser_*.py`, `registry_*.py`, `reprocessing*.py` | Discovery, operator decisions, version selection and historical batches |
| `src/logbridge/api.py`, `*_api.py`, `dashboard/` | Protected loopback routes and offline browser UI |
| `tests/`, `datasets/samples/`, `benchmarks/` | Regression tests, synthetic examples and evaluation harnesses |

Read the [architecture](docs/architecture.md) and development invariants in the checkout’s `AGENTS.md` before changing shared behavior.

## Adding a parser

1. Check whether a [declarative definition](docs/parser-definitions.md) can express the format. Use a unique parser ID, explicit roles, a narrowly scoped detector and an independent parser revision. Validate and test the JSON before proposing activation.
2. For a built-in, implement the [Parser interface](src/logbridge/parsers/__init__.py). Separate detection, field extraction and normalization. Use `recognizes_incomplete` when an identifiable truncated record must stay out of discovery. Raise safe `ParseError` messages and preserve unmapped values. Register the parser in [the registry](src/logbridge/parsers/registry.py) and update relevant dashboard filters, reference text and CLI help.
3. Write synthetic fixtures using documentation addresses and fictional hosts. Include valid, malformed, ambiguous and unrelated records, omitted fields, ambiguous timestamps and repeated keys. Document expected normalized fields and unknowns. Add new data files to the source distribution deliberately. Never force-add ignored real logs.
4. Compare explicit and automatic output except generated IDs and processing times. Cover serialization, original bytes, storage failure, verification, negative detection and historical compatibility. Add collector, import and browser tests for affected paths.

Prefer typed, small functions, public docstrings and the standard library. Use parameterized SQL, bounded input, safe DOM text APIs and sanitized diagnostics. Keep application behavior offline. Never assign roles from an unlabeled position alone or silently change a fingerprint version. Preserve release history and avoid new dependencies without a clear justification.

## Verification

```sh
python -m pytest -q tests/test_auto_parser.py tests/test_declarative.py
python -m ruff check .
python -m ruff format --check .
make test
```

The optional Linux browser suite expects `/usr/bin/chromium`, matching `/usr/bin/chromedriver` and Selenium in the invoking interpreter. It runs local processes and blocks external browser traffic. Use an unused output directory.

```sh
/usr/bin/python3 tests/browser_dashboard.py --cli .venv/bin/logbridge --screenshots dist/browser-review
```

For packaging, build from a clean checkout with only intended files. The default build creates an sdist and then a wheel from that archive. Run the smoke check once in each fresh profile, outside the checkout.

```sh
python -m pip install build twine
out=$(mktemp -d)
python -m build --outdir "$out"
python -m twine check --strict "$out"/*.whl "$out"/*.tar.gz
root=$PWD
wheel=$(realpath "$out"/*.whl)
python -m venv "$out/core"
"$out/core/bin/python" -m pip install "$wheel"
"$out/core/bin/python" -m pip check
(cd "$out" && core/bin/python -I "$root/scripts/check_install.py")
python -m venv "$out/api"
"$out/api/bin/python" -m pip install "${wheel}[api]"
"$out/api/bin/python" -m pip check
(cd "$out" && api/bin/python -I "$root/scripts/check_install.py" --api)
```

The checkout’s CI workflow (`.github/workflows/ci.yml`) runs Python tests, Ruff, builds and smoke checks. Keep external data and full performance runs separate. For evaluation changes document the dataset terms, split, denominators, control groups and abstentions. Do not change previous benchmark labels to improve scores.

## Reports and changes

For bugs, include the version, OS, interpreter, exact command, minimal synthetic input, expected result and sanitized output. Use the [private disclosure guidance](SECURITY.md#report-a-security-concern-privately) for security concerns.

Keep a pull request focused. Explain the problem, changed behavior, compatibility impact and checks actually run. Include before/after evidence for performance changes, synthetic screenshots for UI changes, and migration or rollback notes for stored data. Update tests, documentation and the unreleased changelog. Exclude local environments, secrets, databases, private datasets, build output and unreviewed captures. Leave version bumps, tags and publication to the release owner.
