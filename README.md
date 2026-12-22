# LogBridge

**Offline security log normalization and parser review** · Python 3.11+ · [Release v0.6.0](https://github.com/Niswarth05/logbridge/releases/tag/v0.6.0)

LogBridge turns supported firewall, authentication and HTTP logs into searchable JSON events. It keeps the original text alongside normalized fields so an analyst can check how each event was interpreted. The CLI runs on the Python standard library. The optional local dashboard adds investigation, file import and Parser Studio.

[Quickstart](docs/quickstart.md) · [Five-minute demo](docs/demo.md) · [Screenshot tour](docs/screenshots.md) · [Architecture](docs/architecture.md) · [0.6.0 readiness](docs/release-readiness-0.6.0.md) · [Release notes](docs/release-notes-0.6.0.md)

![LogBridge overview with event counts, HTTP status distribution and recent synthetic events](docs/assets/screenshots/overview.webp)

## The problem

A firewall verdict, a failed login and an HTTP response can describe the same incident in different vocabularies. Guessing the meaning of an unfamiliar field can turn an address into the wrong endpoint or assign a time zone the log never contained. LogBridge separates structure, proposed meanings and an operator's decisions. The project was inspired by Smart India Hackathon problem SIH26156.

| Task | What LogBridge does |
|---|---|
| Ingest | Read UTF-8 lines, preview browser imports or receive UDP and TCP Syslog. Built-ins handle UFW BLOCK/ALLOW, OpenSSH password/public-key attempts and Nginx combined access logs. |
| Investigate | Filter events in SQLite, inspect the original record, verify SHA-256 and trace browser, transport or reprocessing provenance. |
| Discover | Optionally retain bounded samples that no parser recognizes. Compare field structure, types, duplicate counts and conflicting evidence. |
| Extend | Review mappings, generate a declarative JSON definition, test it, approve an inactive version and explicitly activate or roll it back. |

## New in v0.6.0

Check a parser against [independently labeled records](docs/semantic-validation.md) in the CLI or Parser Studio. The review shows expected and actual values side by side. A mismatch blocks registration. When all labeled port pairs are equal, Studio flags the direction as unresolved and requires a separate risk acknowledgement.

## Run the dashboard

From a source checkout on Linux with Python, venv and Make installed, run the following commands. The first install needs a package source or an [offline wheelhouse](docs/quickstart.md#offline-installation).

```sh
python3 -m venv .venv
.venv/bin/python -m pip install '.[api]'
make demo
```

Open [the dashboard](http://127.0.0.1:8000/) or [local API documentation](http://127.0.0.1:8000/docs). Each demo creates a **new private database** with 14 synthetic events and 11 retained observations in four groups. It prints the path and leaves the file available after Ctrl+C. Use `make demo PORT=8080` if needed. For an existing database, use `logbridge serve --db events.sqlite3` in the activated environment.

## Use the CLI

For CLI-only use, install with `.venv/bin/python -m pip install .` instead of the API extra. Run from the repository root.

```sh
source .venv/bin/activate
db="$(mktemp -d)/events.sqlite3"
logbridge parse datasets/samples/nginx.log --parser auto --db "$db"
logbridge search --db "$db" --parser nginx --http-status 403
id=$(logbridge search --db "$db" --limit 1 | python -c 'import json,sys; print(json.load(sys.stdin)["event_id"])')
logbridge get "$id" --db "$db"
logbridge verify "$id" --db "$db"
```

Omit `--db` to stream JSON Lines without storage. Auto selection requires exactly one matching detector per record. The [mixed fixture](datasets/samples/mixed.log) emits four events, reports line 2 on stderr and exits 1. [CLI examples, parser coverage and filter semantics](docs/cli.md)

### Live collection

Run either listener in its own terminal, sharing the dashboard's database path. Both default to `127.0.0.1:1514`.

```sh
logbridge collect --transport udp --parser auto --db events.sqlite3
logbridge collect --transport tcp --parser auto --db events.sqlite3
```

**Sources** separates observed peers from addresses in log messages. UDP can lose records. TCP accepts newline and octet-counted framing. Neither transport authenticates senders, encrypts messages or confirms a database commit to the sender. [Sending examples and counters](docs/collection.md) · [Browser import and Linux lab](docs/dashboard.md)

## Parser Studio

![Parser Studio field editor showing six reviewed firewall mappings and the evidence for each](docs/assets/screenshots/mapping.webp)

Use `--parser auto --retain-unknown --db PATH` on file or collector ingestion. Only eligible zero matches enter discovery. Malformed recognized records and ambiguous matches stay out. Browser import does not populate discovery storage.

1. Inspect a group and its distinct samples. Repeated bodies do not increase mapping support.
2. Review field roles. **Automatic suggestions** require compatible values and supported labels. **Header-assisted suggestions** use column names or typed metadata confirmed by an operator. **Manual assignments** express operator knowledge, such as which endpoint an unlabeled IP represents. Each choice still undergoes validation.
3. Generate and test a draft. Choose a [labeled JSON file](docs/semantic-validation.md#parser-studio) under **Independent expectations**. Review structural checks and independent comparisons separately. A mismatch or rejected labeled record blocks approval. Partial or missing evidence requires a separate risk acknowledgement. Approval registers an inactive version. Activation changes future selection for that database.
4. To revisit history, preview retained observations and confirm a separate batch. This appends linked events, leaves old events intact and skips samples already processed by the same definition.

**Check field meaning before approval.** Studio tests extraction against the assignments you chose. Reversing two valid IP columns can produce zero field mismatches. Compare the preview with a known source and destination from the log producer’s documentation or a controlled event. [Worked example](docs/parser-generation.md#checking-endpoint-direction)

[Studio recipes](docs/studio.md) · [Mapping rules](docs/candidate-mapping.md) · [Generation](docs/parser-generation.md) · [Registry](docs/registry.md) · [Historical reprocessing](docs/reprocessing.md)

### Check a parser against independent labels

Write the expected fields from the source specification or a controlled event. Use the same labels for each candidate. The [semantic validator](docs/semantic-validation.md) runs offline without database access.

```sh
lab=datasets/samples/semantic-validation
logbridge parser validate-semantics "$lab/correct.json" "$lab/endpoints.json"
logbridge parser validate-semantics "$lab/reversed.json" "$lab/endpoints.json" --json
```

The first command passes six checks. The deliberately reversed definition fails four checks and exits 1. Incomplete evidence exits 3 when no failure is found. For [endpoint direction](docs/semantic-validation.md#endpoint-direction), label both roles on the same record and include a distinct pair for each of IP addresses and ports. Equal values alone give a partial assessment. A pass covers only the fields and records in scope.

### Use a local definition

Schema v1 supports literal detection and delimited or key-value extraction. Schema v2 supports reviewed CSV, TSV and pipe-separated columns. Directory definitions are an explicit CLI choice independent of the database registry.

```sh
defs=datasets/samples/declarative/definitions
logbridge parser validate "$defs/lab-firewall.json"
logbridge parser test "$defs/lab-firewall.json" datasets/samples/declarative/firewall.txt
logbridge parse datasets/samples/declarative/firewall.txt --parser lab-firewall --parser-dir "$defs"
```

[Definition specification](docs/parser-definitions.md) · [Synthetic inputs and expected results](datasets/samples/README.md)

## Architecture

```mermaid
flowchart LR
    A[Files and Syslog] --> B{Parser selection}
    I[Browser import] --> B
    B -->|One parser| C[Normalize and validate]
    B -->|Eligible opt-in zero match| D[Retained samples]
    D --> E[Parser Studio]
    E -->|Approve then activate| F[Versioned registry]
    F --> B
    C --> G[(SQLite events and provenance)]
    G --> H[CLI and local dashboard]
```

[Component diagrams and transaction boundaries](docs/architecture.md) explain when output is durable and which bytes each digest covers.

## Evaluation

- The [maintenance replay](docs/evaluation/real-world-evaluation.md#openssh-maintenance-replay) matched 4,615 of 4,615 **in-scope** SSH and combined HTTP records, up from 4,614 in v0.5.0. The other 16,029 records in the main corpus were outside those grammars.
- [Independent validation](docs/release-readiness-0.6.0.md#endpoint-evidence-replay) detected six of nine deliberately faulty trials on external records. Three remained inconclusive. On the five equal-port records, both correct and swapped mappings now receive partial assessments. No faulty trial passed.
- [Native columns](docs/evaluation/native-columns.md) required human review. In [three small mapping probes](docs/evaluation/semantic-mapping.md), confirmed labels supported 10 correct suggestions across 31 positions. Removing the labels produced none. [Structural comparison](docs/evaluation/structural-groups.md) reduced mixed-template groups but left some collisions.

### Measure local performance

The [baseline](docs/evaluation/performance.md) distinguishes parsing from durable ingestion. In the [batching experiment](docs/evaluation/performance-optimization.md#separate-write-experiments), 25-event batches reached 3,042 events/s versus 308 with individual indexed writes. This is one workstation and workload. See [v0.5.0 high-load results](docs/release-readiness.md#performance-comparison) for delivery losses and variation.

With the development extras installed, `make benchmark-performance-quick` runs synthetic checks. The full `make benchmark-performance` also uses [verified local datasets](docs/evaluation/real-world-evaluation.md#reproduce-the-study) when available.

## Security and limitations

Use a private, single-operator workstation. Local processes share API privileges. The dashboard binds to loopback and enforces Host, origin and CSRF checks. Stored logs and backups can contain credentials and personal data. A digest checks consistency with saved bytes. A writer able to change both can produce a matching pair. [Deployment and backups](SECURITY.md) · [Threat model](docs/security/threat-model.md) · [Security review](docs/security/security-review.md)

File records are limited to 64 KiB including line endings. [OpenSSH attempts](docs/cli.md#parse-an-openssh-authentication-log) accept repeated spaces and horizontal tabs between fields. Usernames still occupy one token. General RFC 5424 envelopes, arbitrary SSH service notices, multiline records and custom access-log layouts are outside built-in coverage. Real UFW validation is pending. This release makes no production-readiness, OCSF compliance or security certification claim.

## Development and roadmap

```sh
.venv/bin/python -m pip install -e '.[dev,api,api-test]'
make test
make lint
```

See [Contributing](CONTRIBUTING.md) for parser tests, fixtures and offline browser checks. Both the CLI and Parser Studio support independent semantic checks. Real UFW validation and longer collection trials remain open. Authentication, encrypted transport and storage protection need separate design.

[Changelog](CHANGELOG.md) · [Release notes](docs/release-notes-0.6.0.md) · [Third-party notices](src/logbridge/swagger_ui/VENDOR.md)

## License

LogBridge is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attributions. Bundled Swagger UI assets and their components retain their [upstream terms](src/logbridge/swagger_ui/VENDOR.md). External evaluation datasets have [separate terms](docs/evaluation/real-world-evaluation.md) and are excluded from this distribution.
