# LogBridge v0.6.0 release notes

**22 December 2026 · Independent semantic validation**

LogBridge now checks what a parser's output means against examples you label independently. Use the CLI for repeatable comparisons or review results in Parser Studio before registering a version.

## Changes since v0.5.0

- Check a custom parser against independently labeled examples with [`logbridge parser validate-semantics`](semantic-validation.md). See exact expected and actual values, parse errors and coverage in the terminal or JSON. CLI-only installs still use the standard library.
- Load the same JSON in [Parser Studio](screenshots.md#independent-validation). Structural tests and field comparisons have separate results. A labeled mismatch or parse failure blocks registration. Partial and unassessed results require explicit acknowledgement. A passing check covers only the declared fields and examples.
- Approval reruns the checks on the server. A failed final comparison invalidates the matching receipt. Retest with passing evidence or correct the draft. The audit summary records both digests, counts, outcome and applicable risk acknowledgement. The label file and comparisons stay out of the registry. Oversized expectation uploads return HTTP 413.
- OpenSSH parser `0.1.2` handles tabs and repeated spaces between supported authentication fields. Standalone service notices and usernames containing whitespace remain outside its scope. The optional API test environment uses HTTPX2 for current Starlette compatibility.

## Install and verify

Download `logbridge-0.6.0-py3-none-any.whl`, `logbridge-0.6.0.tar.gz` and `SHA256SUMS` from the [GitHub release](https://github.com/Niswarth05/logbridge/releases/tag/v0.6.0) into one directory. On Linux, verify both packages before installing the wheel.

```sh
sha256sum --check SHA256SUMS
python3 -m venv .venv
.venv/bin/python -m pip install ./logbridge-0.6.0-py3-none-any.whl
.venv/bin/logbridge --version
```

For the dashboard, install `'./logbridge-0.6.0-py3-none-any.whl[api]'` instead. The API extra requires a package source or a prepared [offline wheelhouse](quickstart.md#offline-installation). The source distribution includes the synthetic examples, benchmarks and documentation.

## Upgrade and review

Back up the database before upgrading. Restart the local server and retest open drafts. Existing approved definitions, active selections and historical event bytes remain usable without relabeling. Registration saves an inactive version. Activation, rollback and historical reprocessing remain separate explicit actions.

Clients that register new versions must follow the [review protocol](registry.md#local-api). Send the same expectation file bytes for test and approval. When the status is partial or unassessed, even if all values were compared, prompt the reviewer before sending `acknowledge_semantic_risk: true`. Keep the review on one process. Receipts expire after 15 minutes and may be evicted earlier. An exact retry of a committed approval is idempotent.

## Limits

Choose different endpoint values and include the fields that could be confused. On the [five equal-port records](release-readiness-0.6.0.md#endpoint-evidence-replay), swapping the ports cannot change the output. Both candidates now receive partial assessments with a direction warning. Include a contrasting example before relying on the mapping. The operator supplies the labels. LogBridge cannot prove their independence, authenticate a reviewer or extend a comparison beyond its scope. Treat comparison reports and approval notes as sensitive.

This remains a local application. Plaintext collectors do not authenticate senders. Real UFW validation is still pending. See [release checks](release-readiness-0.6.0.md) for tested configurations and performance limits.
