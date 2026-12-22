# Quickstart

Use a Linux checkout or unpacked source distribution. Run the commands from its root. The wheel installs the application. The checkout and source distribution also contain examples and Make targets. Python 3.11 is the declared minimum. The current test matrix uses 3.13 and 3.14. On Debian or Kali, ensure the matching Python venv package is available. Use an account without elevated privileges.

## Install one profile

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install '.[api]'
logbridge --version
logbridge --help
```

Expect `logbridge 0.6.0.dev0`. For the **CLI only**, replace the install line with `python -m pip install .`. Parsing, collection, search, verification and registry commands work without FastAPI. To add the dashboard later, install the API extra in that same environment. For editable development and the full test suite follow [Contributing](../CONTRIBUTING.md).

## Parse and verify

Keep this shell open. The temporary directory is new on every run. Only synthetic data is used here.

```sh
umask 077
work=$(mktemp -d)
db="$work/events.sqlite3"
logbridge parse datasets/samples/nginx.log --parser nginx --db "$db" > "$work/events.jsonl"
logbridge search --db "$db" --count
logbridge search --db "$db" --http-status 403 --count
id=$(python -c 'import json,sys; print(json.loads(sys.stdin.readline())["event_id"])' < "$work/events.jsonl")
logbridge get "$id" --db "$db"
logbridge verify "$id" --db "$db"
```

Expect four events, one HTTP 403 and a verified digest. The first request target retains `/login?next=%2Fdashboard`. The JSON Lines output includes original records. Protect both files. To see error handling, run `logbridge parse datasets/samples/mixed.log --parser auto`. Four events reach stdout and one diagnostic identifies line 2 on stderr. Exit 1 is expected for this exercise.

## Investigate locally

```sh
logbridge serve --db "$db"
```

Open [Events](http://127.0.0.1:8000/#events), select an event and choose **Verify integrity**. Visit [Swagger UI](http://127.0.0.1:8000/docs) to try `GET /api/v1/health`. Ctrl+C stops the server. If the port is busy add `--port 8080` and update the URL. Keep this unauthenticated service on a private workstation.

For a larger synthetic investigation, stop the server and run `make demo`. It creates its own database. Continue with the [five-minute walkthrough](demo.md). See [CLI recipes](cli.md), [collection](collection.md) and [browser import](dashboard.md#import-a-log-file-from-the-browser).

## Offline installation

On a connected build machine with the same interpreter, OS and architecture, build a wheelhouse from this reviewed checkout. Repeat for each Python version. Use a new directory.

```sh
python -m pip wheel --wheel-dir dist/wheelhouse '.[api]'
```

Transfer the wheelhouse over a trusted channel and verify its contents. In a fresh activated environment at the destination, from the directory containing the transferred `wheelhouse`, run the following command. It installs a prebuilt wheel without a build backend or package index at the destination.

```sh
python -m pip install --no-index --find-links wheelhouse 'logbridge[api]==0.6.0.dev0'
python -m pip check
```

Use `logbridge==0.6.0.dev0` for the CLI profile. The dashboard and documentation use locally bundled assets. External evaluation datasets are optional and separately licensed.

## Troubleshooting

- **Command missing** — activate the environment or use `.venv/bin/python -m logbridge`.
- **API extra missing** — check which environment runs the server. `make install` alone sets up the core development tools.
- **Database unavailable** — confirm the path and directory permissions. Reads do not create a database. Ingest one supported record before searching a fresh path.
- **Old or sensitive database** — review [backup and restore](../SECURITY.md#back-up-and-restore) before allowing a writer to update its schema.
