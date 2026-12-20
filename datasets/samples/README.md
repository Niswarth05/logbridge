# Synthetic log samples

These records were written for LogBridge. They use fictional hostnames and documentation IP ranges.

- `ufw.log` includes IPv4 TCP and ICMP, IPv6 UDP and ICMPv6, and an incomplete record. It includes ISO timestamps with offsets, a legacy syslog timestamp, and a relative kernel timestamp.
- `ufw-malformed.log` includes a record without a UFW marker, a UFW record without packet fields, and a record with invalid IP and port values. The last record still produces an event with warnings.
- `ssh.log` covers accepted and failed password and public-key authentication, IPv4 and IPv6 clients, and an invalid-user attempt. The fingerprint text is fictional.
- `nginx.log` covers the combined-format acceptance record, a successful IPv6 request with response bytes, a missing request, and Nginx hexadecimal escapes in a user agent.
- `mixed.log` contains UFW, an unrecognized synthetic message, OpenSSH, Nginx with a UFW marker inside the user agent, and another UFW record. Auto mode emits four events and reports line 2.
- `declarative/` contains synthetic delimited firewall and authentication records, a key-value gateway record, and their parser definitions. `expected.json` records the expected normalized fields, excluding generated IDs and processing times.
- `unknown.txt` contains four synthetic observations and no parser definition. The first two share a structure despite different timestamps, addresses, counts and quoted values. The third uses pipe delimiters and the fourth changes a key name. Fingerprint v1 produces three groups.
- `candidate-mapping.json` labels six synthetic Stage 4A cases and two structural rejection cases. Each case supplies a separate sample set to the analyzer.
- `advanced-mapping.json` contains 84 independent Stage 4B field labels across six categories. Each case lists synthetic records, expected targets or reasons in position order and, where applicable, UTC eligibility. Feed these cases to the analyzer directly. Some tests deliberately mix shapes that fingerprint v1 would store separately.
- `advanced-discovery.txt` is the CLI input for the [mapping walkthrough](../../docs/studio.md#review-candidate-field-mappings). The firewall, web and authentication groups each include two distinct bodies and one duplicate. A fourth group exercises ambiguous labels and a partially recognized protocol. All eleven records are synthetic and have no matching built-in parser.
- `native-columns.csv` and `native-columns.tsv` are synthetic data-only rows for the [column editor](../../docs/studio.md#review-native-columns). They exercise quoted addresses, doubled quotes, empty trailing cells, IPv6 and space-containing TSV suffixes. The walkthrough supplies labels separately.
- `structural-variants.txt` contains seven synthetic observations with reordered keys, an optional field, empty and missing values, a duplicate, mixed IP families and conflicting authentication port types. See [Compare structural variants](../../docs/studio.md#compare-structural-variants).
- `semantic-mapping.json` contains independent synthetic Stage 7A.3 labels for whole-name aliases, collisions, unsupported representations, explicit epoch units and optional fields. Null labels require abstention. The separate optional cases score a named key across related observations.
