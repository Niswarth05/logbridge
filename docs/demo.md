# Five-minute investigation

Run this demonstration on a private workstation. Allow time for [installation](quickstart.md) before the timed walkthrough. From the checkout with Python, venv and Make available, prepare the full application once.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install '.[api]'
```

## 0:00 — Load the case

```sh
make demo
```

Open [LogBridge](http://127.0.0.1:8000/). The target uses the installed CLI to ingest five UFW, five SSH and four Nginx records, then retains eleven eligible unknown observations from [advanced-discovery.txt](../datasets/samples/advanced-discovery.txt). These rejections stay outside the **14** events. The script checks the totals before it starts the server. It ignores `DB` and never reuses a database. Use `make demo PORT=8080` to change the port.

## 0:40 — Check an event

Open **Events**, expand **Advanced filters**, set HTTP status to `403` and apply. Open the one result. Compare the request target and its percent encoding with the original record. Choose **Verify integrity**. A match establishes consistency with the stored digest. The source device remains unauthenticated.

## 1:20 — Discover an unfamiliar record

Open **Parser Studio**. There are four groups. Select the row containing `SPT`, then **Structure**. Three observations supply two distinct bodies. Check the six key-value fields. The duplicate does not add evidence. Use **Samples → Reveal samples** only to inspect this synthetic input.

## 2:00 — Map and generate

Choose **Suggested mappings → Edit mappings → Accept all compatible**. Check that `SRC` and `DST` have separate endpoint roles and `SPT` and `DPT` map to the correct ports. **Validate mappings** should pass. Choose **Generate parser**.

| Setting | Value |
|---|---|
| Parser ID | `demo-firewall` |
| Display name | Synthetic firewall |
| Version | `1.0.0` |
| Category | `network` |
| Event type | `firewall` |
| Source type | `lab` |

Confirm the classification and the `SRC=` prefix with its required key boundaries. Choose **Generate definition → Test samples**. Expect three successful records. Inspect a preview and check the explicit verdict translation from `DENY` to `block`.

## 3:15 — Approve, then activate

Select **Review and register**. Review the controls and digest, check the approval box and choose **Approve and register**. The new parser is inactive. Open **View registered parsers → Inspect → Verify integrity**. Choose **Activate**, review the impact and confirm. Activation affects new selections. The database still contains 14 events.

## 4:05 — Reprocess exactly three observations

Return to the group containing `SPT`. Open **Reprocess samples**, select `demo-firewall` and choose **Preview retained samples**. Leave all three selected. Choose **Review and save → Confirm and save**. Open **View batch events** and inspect the original observation and parser version. There are now **17 events**. Previewing the group again with this definition should report three skipped samples.

For an independent check in another terminal, set `db` to the exact database path printed by the demo. Run from the checkout.

```sh
source .venv/bin/activate
logbridge search --db "$db" --count
logbridge search --db "$db" --parser demo-firewall --count
logbridge registry verify demo-firewall 1.0.0 --db "$db"
logbridge reprocess history --db "$db"
```

Press Ctrl+C in the server terminal. The private temporary directory remains available until you remove it or the OS cleans it. Start a new demo for another run. [Screenshot tour](screenshots.md) shows separate synthetic sessions, so totals and IDs differ.
