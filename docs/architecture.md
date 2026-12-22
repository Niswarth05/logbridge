# LogBridge architecture

LogBridge runs as local Python processes sharing a SQLite file. A CLI-only installation has no third-party runtime dependencies. The optional FastAPI/Uvicorn process serves the dashboard, API and offline Swagger UI. Neither a collector nor a background parser service is needed for file analysis.

## 1. Overall system

```mermaid
flowchart LR
    CLI[File CLI] --> Engine[Python processing engine]
    UDP[UDP datagrams] --> Q[Bounded collector queue]
    TCP[TCP framer] --> Q
    Q --> Engine
    Browser[Dashboard and Swagger] --> API[Loopback API]
    API -->|Import preview| Engine
    API -->|Review and confirmation| Studio[Parser Studio services]
    Engine --> DB[(SQLite)]
    Studio --> DB
    DB --> Reads[Search and inspection]
    Reads --> CLI
    Reads --> API
```

[cli.py](../src/logbridge/cli.py) owns file input, diagnostics and collector signals. [api.py](../src/logbridge/api.py) selects the database at startup and mounts local assets. The [dashboard](../src/logbridge/dashboard) renders results as text. Browser access assumes a single trusted operator. See the [threat model](security/threat-model.md).

## 2. Ingestion and selection

```mermaid
flowchart TD
    In[One bounded record] --> Mode{Selection}
    Mode -->|Explicit| Parse[Extract and normalize]
    Mode -->|Auto| Match{Detector matches}
    Match -->|One| Parse
    Match -->|Multiple| Reject[Reject with diagnostic]
    Match -->|Zero| Check{Eligible for retention?}
    Check -->|Yes| Unknown[(Unknown samples)]
    Check -->|No| Reject
    Parse -->|Parse error| Reject
    Parse -->|Event and warnings| Serialize[Serialize once]
    Serialize --> Store{Save requested?}
    Store -->|No| Print[JSON Lines]
    Store -->|Yes| Commit[Commit event and digest]
    Commit --> Publish[Publish or count as accepted]
```

- [Parser selection](../src/logbridge/parsers/registry.py) is per record. Explicit selection uses only the named parser. Auto reports all competing matches. Failure after a single match never triggers an unrelated fallback. A literal-prefix index can eliminate impossible v1 candidates without giving any detector priority.
- CLI directories are explicit and process-local. A [database snapshot](../src/logbridge/registry_runtime.py) adds active versions when a database is specified. Duplicate IDs fail loading. A file pins its selection. An import pins a preview and rechecks the revision at commit. Collectors refresh at heartbeats and reject during a failed reload.
- Parsers implement [detect, extract and normalize](../src/logbridge/parsers/__init__.py). [Shared conversions](../src/logbridge/normalization.py) feed the [event model](../src/logbridge/event.py). Preserve unknown roles and missing times. Original text, unmapped values, warnings and parser metadata remain distinct.
- [TCP framing](../src/logbridge/tcp_framing.py) consumes byte counts or line delimiters before UTF-8 decoding. The [collector writer](../src/logbridge/collector.py) handles a bounded queue. UDP drops on overflow. TCP applies backpressure. A message is accepted only after commit. See [collection limits](collection.md).

## 3. Unknown format discovery

```mermaid
flowchart LR
    Z[Eligible zero match] --> FP[Fingerprint v1]
    FP --> G[Group and count]
    G --> Retain[Latest or representative retention]
    Retain --> S[(Samples and SHA-256)]
    S --> Check[Verify bytes]
    Check --> Analyze[Distinct-body analysis]
    Analyze --> Structure[Layout and field observations]
    Analyze --> V[Optional variant comparison]
    Structure --> Suggest[Candidate roles or abstentions]
```

[Unknown storage](../src/logbridge/unknown_storage.py) is opt-in on auto file and collector paths. Malformed known layouts, ambiguous matches, invalid encoding and transport failures are excluded. Retained messages remain rejections. One transaction updates counts, original bytes, source observations and evictions. Structural grouping never changes event IDs. [Comparison](../src/logbridge/structural_groups.py) can flag optional keys without merging fingerprint identities.

The [analyzer](../src/logbridge/unknown_analysis.py) counts distinct record bodies. An ordered sample-ID revision detects retention changes. A content digest checks each retained record used as evidence. [Candidate mapping](candidate-mapping.md) distinguishes compatible explicit labels, operator-confirmed headers and manual decisions. IP shape alone supplies no endpoint role.

## 4. Parser generation

```mermaid
flowchart LR
    E[Current sample revision] --> M[Review or assign fields]
    M --> V{Server validation}
    V -->|Conflict or stale| M
    V -->|Valid| D[Confirm classification and detector]
    D --> J[Generate JSON]
    J --> L[Validate definition]
    L --> T[Run samples and controls]
    T -->|Failed| M
    T -->|Passed| R[Check independent evidence]
```

The browser keeps the editable draft in memory. [Validation](../src/logbridge/mapping_validation.py) rebuilds evidence server-side. [Generation](../src/logbridge/parser_generation.py) uses the same [schema validator](../src/logbridge/parsers/definition.py) as the CLI. V1 supports named or delimited data. V2 requires reviewed native columns and defaults to explicit selection. [Sample tests](../src/logbridge/parser_testing.py) check the actual engine against bounded evidence. They derive expected values from the same reviewed positions and targets, so [endpoint direction](parser-generation.md#checking-endpoint-direction) still requires independent evidence from the operator. Preview and download do not install a parser.

The offline [semantic check](semantic-validation.md) follows a separate path. [Expectation loading](../src/logbridge/expectations.py) validates an independently declared field scope and labeled records. [Comparison](../src/logbridge/semantic_validation.py) accepts a parsing callable and these labels. Only the callable sees the candidate definition. The comparator receives an event or a parse failure and never constructs expectations from the candidate. The comparison itself has no side effects. Studio uses the same comparator at test time and again inside the approval transaction. Only aggregate evidence enters the registered version.

## 5. Approval and activation

```mermaid
flowchart TD
    R[Structural checks passed] --> S{Independent result}
    S -->|Failed| Block[Approval blocked]
    S -->|Partial or unassessed| Risk[Explicit risk acknowledgement]
    Risk --> Approve{Operator approves?}
    S -->|Passed| Approve
    Approve -->|Yes| Recheck[Rebuild and retest under lock]
    Recheck --> Save[(Inactive immutable version)]
    Save --> Activate[Confirm activation and expected revision]
    Activate --> Validate[Check digest and collisions]
    Validate --> H[(Append transition)]
    H --> Active[Updated selection]
    Active --> Change[Switch, roll back or deactivate]
    Change --> Activate
```

[Registration](../src/logbridge/registration.py) binds the tested settings, evidence and summary to a 15-minute receipt. It commits the version, approval and audit records together. [Activation](../src/logbridge/activation.py) checks the expected revision and exact requested change. Successful transitions are append-only. A retry with the same request and ID returns the recorded result. Only one version per parser ID can be active. Rollback changes future selection. [Registry details](registry.md)

## 6. Historical reprocessing

```mermaid
flowchart LR
    A[Active version] --> P[Server preview]
    S[Retained sample IDs] --> P
    P --> Classify{Prior result?}
    Classify -->|Same definition| Skip[Skip]
    Classify -->|Different definition| Ack[Require repeat acknowledgement]
    Classify -->|First result| Confirm[Confirm]
    Ack --> Confirm
    Confirm --> Verify[Recheck evidence and selection]
    Verify -->|Changed| Refresh[New preview required]
    Verify -->|Unchanged| New[(Append events and history)]
```

[Reprocessing](../src/logbridge/reprocessing.py) uses sample identity, so identical bytes from two observations can produce two events. A preview contains the exact proposed payloads. The write transaction rechecks evidence, version and prior links. New events, source metadata and batch history commit together. Reprocessing cannot recover evicted samples. [Confirmation and retries](reprocessing.md)

## 7. Event storage and provenance

```mermaid
flowchart TD
    Payload[Serialized event JSON] --> Digest[SHA-256 over UTF-8]
    Payload --> Events[(Events)]
    Digest --> Events
    Events --> Index[(Rebuildable search fields)]
    Events -->|Browser| Import[File digest, import ID and line]
    Events -->|Live| Transport[Payload bytes, peer and session]
    Events -->|Historical| Batch[Sample identity, batch and prior events]
    Events --> Verify[Recompute digest on request]
```

[Storage](../src/logbridge/storage.py) uses unique event IDs. [Search](../src/logbridge/search.py) reads the original JSON and uses a [projection](../src/logbridge/event_index.py) when complete in the read snapshot. Writers initialize missing schema and backfill the projection. Readers fall back to JSON without migrating databases.

| Write boundary | Committed together |
|---|---|
| CLI file | Event JSON, SHA-256 and projection. One event by default or a bounded batch. Output follows commit. |
| Collector | Event batch plus original payload bytes, observed transport metadata, session links and acceptance checkpoint. Heartbeats and final status have separate updates. |
| Browser import | All successful preview events, projections, digests, import metadata and line links in one transaction after duplicate and revision checks. |
| Historical review | All confirmed new events, projections, digests, evidence links and batch history in one transaction. |

A failed write rolls back its transaction. Earlier commits survive. In-memory queues and uncommitted batches can be lost on abrupt termination. The digest covers the stored JSON including raw text and embedded registered-parser references. It excludes output framing, separate provenance tables and indexes. Verification cannot authenticate a device or detect replacement of both payload and digest. Legacy rows without digests remain identifiable. [Backup procedure](../SECURITY.md#back-up-and-restore)
