"""Command-line entry point for LogBridge."""

import argparse
import json
import os
import signal
import sqlite3
import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import nullcontext
from dataclasses import replace
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import BinaryIO
from uuid import uuid4

from logbridge.activation import prepare_change, transition
from logbridge.batching import (
    DEFAULT_BATCH_SIZE,
    DEFAULT_FLUSH_MS,
    BatchWriter,
    validate_window,
)
from logbridge.candidate_mapping import suggest_mappings
from logbridge.collector import DEFAULT_HOST, DEFAULT_PORT, CollectorError, collect_udp
from logbridge.event import Event
from logbridge.expectations import load_expectations
from logbridge.parsers import ParseError
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.definition import DefinitionError
from logbridge.parsers.registry import PARSERS as _PARSERS
from logbridge.parsers.registry import (
    ParserRegistry,
    UnrecognizedFormat,
    load_custom_definition,
    load_parser_registry,
    record_parser,
)
from logbridge.records import MAX_RECORD_BYTES
from logbridge.registry_runtime import load_snapshot
from logbridge.registry_state import history
from logbridge.registry_storage import (
    RegistryError,
    export_registered,
    inspect_registered,
    list_registered,
    verify_registered,
)
from logbridge.reprocessing import ReprocessingService
from logbridge.reprocessing_storage import batch_detail, list_batches
from logbridge.search import EventQuery, count_events, search_events
from logbridge.semantic_validation import ValidationReport, validate_samples
from logbridge.storage import (
    insert_events,
    load_event,
    open_event_database,
    verify_event,
)
from logbridge.tcp_collector import collect_tcp
from logbridge.unknown_analysis import analyze_group
from logbridge.unknown_storage import RetentionPolicy, UnknownStore, inspect_unknown


def _display(value: str | Path) -> str:
    """Escape user-provided text for single-line diagnostics."""
    return ascii(str(value))[1:-1]


def _print_stored(payload: str) -> None:
    """Escape hidden controls on a terminal only. Pipes retain the original JSON."""
    if sys.stdout.isatty():
        payload = "".join(
            ch if ch.isprintable() else json.dumps(ch)[1:-1] for ch in payload
        )
    print(payload)


def _storage_error(path: Path, message: str | Exception) -> int:
    if isinstance(message, sqlite3.Error):
        # Engine errors can include untrusted content from a trigger or schema.
        message = getattr(message, "sqlite_errorname", "database operation failed")
    elif isinstance(message, Exception):
        message = str(message)
    print(
        f"logbridge: {_display(path)}: storage error: {_display(message)}",
        file=sys.stderr,
    )
    return 1


def _missing_event(event_id: str, path: Path) -> int:
    print(
        f"logbridge: {_display(path)}: event ID not found: {_display(event_id)}",
        file=sys.stderr,
    )
    return 1


def _bounded_records(records: BinaryIO) -> Iterator[bytes | None]:
    while record := records.readline(MAX_RECORD_BYTES + 1):
        if len(record) <= MAX_RECORD_BYTES:
            yield record
            continue
        while record and not record.endswith(b"\n"):
            record = records.readline(MAX_RECORD_BYTES + 1)
        yield None


def _parse_file(
    path: Path,
    parse_record: Callable[[str], Event],
    db_path: Path | None = None,
    *,
    batch_size: int = 1,
    flush_ms: int = DEFAULT_FLUSH_MS,
    retention: RetentionPolicy | None = None,
) -> int:
    """Stream successful records to stdout and report failures with line numbers."""
    display_path = _display(path)
    failed = False
    storage = open_event_database(db_path) if db_path is not None else nullcontext()
    try:
        if db_path is not None and db_path.exists() and path.samefile(db_path):
            return _storage_error(
                db_path, "input log and database must be different files"
            )
        with path.open("rb") as records, storage as database:
            batch = (
                BatchWriter(database, insert_events, batch_size, flush_ms)
                if database is not None
                else None
            )
            buffered = 0

            def publish() -> None:
                nonlocal buffered
                if batch:
                    for _, payload in batch.flush():
                        print(payload)
                    buffered = 0

            unknowns = None
            if retention is not None:
                assert database is not None
                unknowns = UnknownStore(database, retention)
            for line_number, record in enumerate(_bounded_records(records), start=1):
                unrecognized = False
                try:
                    if record is None:
                        raise ParseError(f"record exceeds {MAX_RECORD_BYTES} bytes")
                    event = parse_record(record.decode("utf-8"))
                except UnicodeDecodeError:
                    message = "record is not valid UTF-8"
                except ParseError as error:
                    message = str(error)
                    unrecognized = isinstance(error, UnrecognizedFormat)
                else:
                    event_json = json.dumps(event.to_dict())
                    if batch is None:
                        print(event_json)
                    else:
                        # json.dumps uses ASCII escaping. Avoid accumulating large lines.
                        if buffered + len(event_json) > 8 * 1024 * 1024:
                            publish()
                        batch.append((str(event.event_id), event_json))
                        buffered += len(event_json)
                        if batch.wait(1) == 0 or buffered >= 8 * 1024 * 1024:
                            publish()
                    continue

                publish()
                print(
                    f"logbridge: {display_path}:{line_number}: {_display(message)}",
                    file=sys.stderr,
                )
                failed = True
                if unrecognized and unknowns is not None:
                    assert record is not None
                    try:
                        unknowns.retain(
                            record,
                            received_at=datetime.now(UTC),
                            source_type="file",
                            filename=path.name.encode(
                                "utf-8", "backslashreplace"
                            ).decode(),
                            line_number=line_number,
                        )
                    except sqlite3.Error as error:
                        assert db_path is not None
                        code = getattr(error, "sqlite_errorname", type(error).__name__)
                        return _storage_error(
                            db_path, f"unknown retention failed ({code})"
                        )
            publish()
    except sqlite3.Error as error:
        assert db_path is not None
        return _storage_error(db_path, error)
    except OSError as error:
        # Only the OS error text is used because it excludes the unescaped filename.
        print(f"logbridge: {display_path}: {error.strerror}", file=sys.stderr)
        return 1
    return int(failed)


def _get_event(event_id: str, db_path: Path) -> int:
    try:
        event_json = load_event(db_path, event_id)
    except (OSError, sqlite3.Error) as error:
        return _storage_error(db_path, error)
    if event_json is None:
        return _missing_event(event_id, db_path)
    _print_stored(event_json)
    return 0


def _verify_event(event_id: str, db_path: Path) -> int:
    try:
        status = verify_event(db_path, event_id)
    except (OSError, sqlite3.Error) as error:
        return _storage_error(db_path, error)
    if status is None:
        return _missing_event(event_id, db_path)

    display_id = _display(event_id)
    if status == "verified":
        print(f"event {display_id}: verified")
        return 0
    message = "no recorded digest" if status == "missing_digest" else "digest mismatch"
    print(
        f"logbridge: {_display(db_path)}: event {display_id}: {message}",
        file=sys.stderr,
    )
    return 1


def _search(db_path: Path, query: EventQuery, count: bool) -> int:
    try:
        if count:
            print(count_events(db_path, query))
        else:
            for payload in search_events(db_path, query):
                _print_stored(payload)
    except (OSError, sqlite3.Error) as error:
        return _storage_error(db_path, error)
    return 0


def _serve(db_path: Path, port: int) -> int:
    try:
        import uvicorn

        from logbridge.api import create_app
    except ModuleNotFoundError:
        print(
            "logbridge: install LogBridge with the [api] extra to use serve",
            file=sys.stderr,
        )
        return 1
    try:
        app = create_app(db_path)
    except ValueError as error:
        print(f"logbridge: {error}", file=sys.stderr)
        return 1
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=port,
        access_log=False,
        proxy_headers=False,
        limit_concurrency=64,
        backlog=128,
    )
    return 0


def _collect(
    db_path: Path,
    transport: str,
    host: str,
    port: int,
    parser_name: str,
    registry: ParserRegistry,
    retention: RetentionPolicy | None,
    batch_size: int,
    flush_ms: int,
) -> int:
    stopping = False

    def request_stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    def announce(address: str, bound_port: int) -> None:
        endpoint = f"[{address}]" if ":" in address else address
        print(
            f"logbridge: collecting {transport} on {endpoint}:{bound_port}",
            file=sys.stderr,
            flush=True,
        )

    previous = {
        signum: signal.signal(signum, request_stop)
        for signum in (signal.SIGINT, signal.SIGTERM)
    }
    try:
        exit_code = 0
        try:
            receive = collect_tcp if transport == "tcp" else collect_udp
            stats = receive(
                db_path,
                lambda: stopping,
                host=host,
                port=port,
                parser_name=parser_name,
                registry=registry,
                retention=retention,
                batch_size=batch_size,
                flush_ms=flush_ms,
                on_ready=announce,
            )
        except CollectorError as error:
            print(f"logbridge: {_display(str(error))}", file=sys.stderr)
            stats = error.stats
            exit_code = 1
        except ValueError as error:
            print(f"logbridge: {_display(str(error))}", file=sys.stderr)
            return 2
        print(
            f"logbridge: received={stats.received} accepted={stats.accepted} "
            f"rejected={stats.rejected} dropped={stats.dropped} pending={stats.pending} "
            f"failed_persistence={stats.failed_persistence} queue_dropped={stats.queue_dropped}",
            file=sys.stderr,
        )
        return exit_code
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def _list_parsers(registry: ParserRegistry) -> int:
    for parser_id, factory in sorted(registry.items()):
        parser = factory()
        details = {
            "parser_id": parser_id,
            "version": parser.version,
            "origin": "builtin",
        }
        if isinstance(parser, DeclarativeParser):
            details.update(
                origin="custom",
                name=parser.definition.name,
                description=parser.definition.description,
            )
        print(json.dumps(details))
    return 0


def _print_validation(report: ValidationReport) -> None:
    """Show deterministic, terminal-safe comparisons without source records."""
    print(
        f"{report['status']}: {report['compared']}/{report['total']} fields compared, "
        f"{report['mismatches']} mismatches, {report['parse_errors']} parse errors"
    )
    for warning in report.get("direction_warnings", []):
        print("  " + warning["message"])
    for sample in report["samples"]:
        print(f"{sample['id']}: {sample['status']}")
        if sample["parse_error"]:
            print("  Parser rejected the record. Check detection and required fields.")
        for name, result in sample["fields"].items():
            if "expected" not in result:
                print(f"  {name}: unassessed (no label)")
                continue
            expected = json.dumps(result["expected"])
            actual = json.dumps(result["actual"]) if "actual" in result else "no event"
            print(
                f"  {name}: {result['status']} (expected {expected}, actual {actual})"
            )


def _parser_action(args: argparse.Namespace, command: argparse.ArgumentParser) -> int:
    try:
        if args.action == "list":
            return _list_parsers(load_parser_registry(args.parser_dir, _PARSERS))
        definition = load_custom_definition(args.definition, _PARSERS)
    except (DefinitionError, OSError) as error:
        command.error(_display(str(error)))
    if args.action == "validate-semantics":
        try:
            labels = load_expectations(args.expectations)
        except ValueError as error:
            command.error(_display(str(error)))
        report = validate_samples(DeclarativeParser(definition).parse, labels)
        if args.json:
            print(json.dumps(report, sort_keys=True))
        else:
            _print_validation(report)
        return {"passed": 0, "failed": 1, "partially_assessed": 3, "unassessed": 3}[
            report["status"]
        ]
    if args.action == "test":
        return _parse_file(args.file, DeclarativeParser(definition).parse)
    print(
        json.dumps(
            {
                "valid": True,
                "parser_id": definition.parser_id,
                "version": definition.version,
            }
        )
    )
    return 0


def _parse_registry(
    args: argparse.Namespace, command: argparse.ArgumentParser
) -> ParserRegistry:
    try:
        registry = load_parser_registry(args.parser_dir, _PARSERS)
    except (DefinitionError, OSError) as error:
        command.error(_display(str(error)))
    # Check explicit collector IDs before opening a writer or binding a socket.
    # Collectors receive only the base factories and resolve active versions afresh.
    available: ParserRegistry = registry
    if args.db and (
        args.command == "parse"
        or (args.parser != "auto" and args.parser not in registry)
    ):
        available = load_snapshot(args.db, registry).parsers
    if args.parser != "auto" and args.parser not in available:
        choices = ", ".join((*sorted(available), "auto"))
        command.error(
            f"argument --parser: invalid choice: {args.parser!r} (choose from {choices})"
        )
    return available if args.command == "parse" else registry


def _retention_options(command: argparse.ArgumentParser) -> None:
    defaults = RetentionPolicy()
    command.add_argument(
        "--retain-unknown",
        action="store_true",
        help="retain bounded zero-match samples (requires --parser auto and --db)",
    )
    command.add_argument(
        "--unknown-retention",
        choices=("latest", "representative"),
        help="select samples within each group (default: latest)",
    )
    command.add_argument(
        "--unknown-max-groups",
        type=int,
        metavar="N",
        help=f"keep up to N unknown groups (default: {defaults.max_groups})",
    )
    command.add_argument(
        "--unknown-samples-per-group",
        type=int,
        metavar="N",
        help=f"keep up to N samples per group (default: {defaults.samples_per_group})",
    )


def _retention_policy(
    args: argparse.Namespace, command: argparse.ArgumentParser
) -> RetentionPolicy | None:
    groups = args.unknown_max_groups
    samples = args.unknown_samples_per_group
    if not args.retain_unknown:
        if groups is not None or samples is not None or args.unknown_retention:
            command.error("unknown retention limits require --retain-unknown")
        return None
    if args.parser != "auto" or args.db is None:
        command.error("--retain-unknown requires --parser auto and --db")
    defaults = RetentionPolicy()
    try:
        return RetentionPolicy(
            strategy=args.unknown_retention or defaults.strategy,
            max_groups=defaults.max_groups if groups is None else groups,
            samples_per_group=defaults.samples_per_group
            if samples is None
            else samples,
        )
    except ValueError as error:
        command.error(str(error))


def _print_suggestions(report: dict) -> None:
    """Render only the mapping projection, escaping untrusted identifiers."""

    def print_evidence(item: dict) -> None:
        if evidence := item.get("evidence"):
            print("      " + ", ".join(f"{k}={v}" for k, v in evidence.items()))

    print(f"Group {_display(report['group_id'])}  ({report['analysis_status']})")
    print(
        f"Distinct samples {report['distinct_samples']}  Duplicates {report['duplicate_samples']}"
    )
    for warning in report["warnings"]:
        print(f"Warning  {warning}")
    print(f"Suggested ({len(report['suggested'])})")
    for item in report["suggested"]:
        types = ", ".join(f"{kind}={n}" for kind, n in item["types"].items())
        print(
            f"  [{item['position']}] {ascii(item['key'])} -> {item['target']}  "
            f"support={item['support']}  {types}  {item['rationale']}"
        )
        print_evidence(item)
    print(f"Unresolved ({len(report['unresolved'])})")
    for item in report["unresolved"]:
        key = ascii(item["key"]) if "key" in item else "(unlabeled)"
        target = f" ({item['contested_target']})" if "contested_target" in item else ""
        print(
            f"  [{item['position']}] {key}  {item['reason']}{target}  "
            f"support={item['support']}  {item['rationale']}"
        )
        print_evidence(item)


def _unknown_action(args: argparse.Namespace, command: argparse.ArgumentParser) -> int:
    analyze = args.unknown_action in ("analyze", "suggest")
    try:
        if args.unknown_action == "analyze" and args.variants:
            from logbridge.unknown_queries import variant_report

            result = variant_report(args.db, args.group_id)
        elif analyze:
            result = analyze_group(
                args.db,
                args.group_id,
                mapping_evidence=args.unknown_action == "suggest",
                native=args.unknown_action == "analyze" and args.columns,
            )
        else:
            result = inspect_unknown(
                args.db, args.group_id, limit=args.limit, offset=args.offset
            )
    except (OSError, sqlite3.Error) as error:
        return _storage_error(args.db, error)
    except UnicodeError:
        return _storage_error(args.db, "invalid text in retained samples")
    except ValueError as error:
        if analyze:
            return _storage_error(args.db, error)
        command.error(str(error))
    if result is None:
        print(
            f"logbridge: unknown group not found: {_display(args.group_id)}",
            file=sys.stderr,
        )
        return 1
    if args.unknown_action == "suggest":
        result = {"group_id": args.group_id, **suggest_mappings(result)}
        if not args.json:
            _print_suggestions(result)
            return 0
    print(json.dumps(result, indent=2 if analyze and not args.json else None))
    return 0


def _registry_action(args: argparse.Namespace) -> int:
    try:
        if args.action in ("activate", "deactivate", "rollback"):
            if args.request_id is not None and args.expected_revision is None:
                raise RegistryError(
                    "missing_revision", "Use --expected-revision with --request-id."
                )
            change = prepare_change(
                args.db,
                args.parser_id,
                args.action,
                getattr(args, "version", None),
                args.expected_revision,
                args.request_id if args.request_id is not None else uuid4().hex,
            )
            if not args.yes:
                print(
                    f"{args.action} {_display(change.parser_id)} {_display(change.version)} at revision {change.expected_revision}? "
                    "This changes future parsing, including running collectors. Type yes to confirm:",
                    file=sys.stderr,
                )
                if sys.stdin.readline().strip() != "yes":
                    raise RegistryError(
                        "cancelled", "Change cancelled. Use --yes to confirm."
                    )
            result = transition(args.db, replace(change, confirmed=True))
        elif args.action == "history":
            result = history(args.db, args.parser_id, args.limit, args.offset)
        elif args.action == "list":
            result = list_registered(args.db, args.limit, args.offset, args.parser_id)
        elif args.action == "show":
            result = inspect_registered(args.db, args.parser_id, args.version)
        elif args.action == "verify":
            result = verify_registered(args.db, args.parser_id, args.version)
            if not result["verified"]:
                print("logbridge: definition integrity mismatch", file=sys.stderr)
                return 1
        else:
            data = export_registered(args.db, args.parser_id, args.version)
            with os.fdopen(
                os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
            ) as out:
                out.write(data)
            return 0
    except RegistryError as error:
        print(f"logbridge: {error}", file=sys.stderr)
        return 1
    except FileExistsError:
        print("logbridge: export destination already exists", file=sys.stderr)
        return 1
    except (sqlite3.Error, OSError):
        print(
            "logbridge: registry operation failed. Check the database or export destination.",
            file=sys.stderr,
        )
        return 1
    print(json.dumps(result))
    return 0


def _reprocess(args: argparse.Namespace) -> int:
    """Confirm only a freshly displayed, process-local preview."""
    try:
        if args.operation == "history":
            result = list_batches(args.db, args.group_id, args.limit, args.offset)
        elif args.operation == "show":
            result = batch_detail(args.db, args.batch_id)
        else:
            service = ReprocessingService(args.db)
            result = service.preview(
                args.group_id,
                args.parser,
                parser_version=args.parser_version,
                sample_ids=args.sample_id,
            )
            if args.show_events:
                result["events"] = [
                    service.inspect(result["batch_id"], row["sample_id"])
                    for row in result["samples"]
                    if row["event_id"]
                ]
            if args.operation == "confirm" and not result["successful"]:
                print("No new events to save. No batch committed.", file=sys.stderr)
            elif args.operation == "confirm":
                print(json.dumps(result, indent=2), file=sys.stderr)
                print(
                    "Save these successful events? Type yes to confirm.",
                    file=sys.stderr,
                )
                if sys.stdin.readline().strip() != "yes":
                    print("Cancelled. No changes saved.", file=sys.stderr)
                    return 1
                repeat = bool(result["repeat_count"])
                if repeat:
                    print(
                        "Some observations already have events. Type repeat to create additional events.",
                        file=sys.stderr,
                    )
                    if sys.stdin.readline().strip() != "repeat":
                        print("Cancelled. No changes saved.", file=sys.stderr)
                        return 1
                result = service.confirm(
                    result["batch_id"], confirmed=True, allow_repeat=repeat
                )
        print(json.dumps(result))
        return 0
    except RegistryError as error:
        print(f"logbridge: {error}", file=sys.stderr)
    except (sqlite3.Error, OSError):
        print("logbridge: reprocessing failed. Check the database.", file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Run LogBridge and return an exit status."""
    parser = argparse.ArgumentParser(
        prog="logbridge",
        description="Offline-first security log pre-processing framework.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {version('logbridge')}"
    )
    subcommands = parser.add_subparsers(dest="command")
    parse_command = subcommands.add_parser("parse", help="parse a local log file")
    parse_command.add_argument("file", type=Path, help="UTF-8 log file")
    parse_command.add_argument(
        "--parser",
        required=True,
        help="built-in or configured parser ID, or auto to detect each record",
    )
    parse_command.add_argument(
        "--parser-dir", type=Path, help="load approved local JSON definitions"
    )
    parse_command.add_argument(
        "--db", type=Path, help="store parsed events in this SQLite file"
    )
    _retention_options(parse_command)

    collect_command = subcommands.add_parser(
        "collect", help="receive UDP or TCP Syslog"
    )
    collect_command.add_argument("--transport", choices=("udp", "tcp"), default="udp")
    collect_command.add_argument(
        "--host", default=DEFAULT_HOST, help=f"listen address (default: {DEFAULT_HOST})"
    )
    collect_command.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"listen port (default: {DEFAULT_PORT}, 0 selects a free port)",
    )
    collect_command.add_argument(
        "--parser",
        default="auto",
        help="built-in or configured parser ID, or auto to detect each message (default: auto)",
    )
    collect_command.add_argument(
        "--parser-dir", type=Path, help="load approved local JSON definitions"
    )
    collect_command.add_argument(
        "--db", type=Path, required=True, help="SQLite event database"
    )
    _retention_options(collect_command)
    for command, size in ((parse_command, 1), (collect_command, DEFAULT_BATCH_SIZE)):
        command.add_argument(
            "--batch-size",
            type=int,
            default=size,
            help=f"maximum records per durable write, 1–100 (default: {size})",
        )
        command.add_argument(
            "--flush-ms",
            type=int,
            default=DEFAULT_FLUSH_MS,
            help="maximum batching wait, 1–1000 ms (default: 10)",
        )

    unknown_command = subcommands.add_parser(
        "unknown", help="inspect retained unknown formats read-only"
    )
    unknown_actions = unknown_command.add_subparsers(
        dest="unknown_action", required=True
    )
    groups = unknown_actions.add_parser(
        "list", help="summarize groups without raw records"
    )
    groups.set_defaults(group_id=None)
    show = unknown_actions.add_parser("show", help="display raw samples and provenance")
    show.add_argument("group_id")
    analyze = unknown_actions.add_parser(
        "analyze", help="describe structure across distinct retained samples"
    )
    mode = analyze.add_mutually_exclusive_group()
    mode.add_argument(
        "--variants",
        action="store_true",
        help="compare structural variants and field presence across retained groups",
    )
    mode.add_argument(
        "--columns",
        action="store_true",
        help="inspect bounded CSV, TSV and pipe interpretations without showing cell values",
    )
    suggest = unknown_actions.add_parser(
        "suggest",
        help="review candidate field mappings from structural and value evidence",
    )
    for action in (analyze, suggest):
        action.add_argument("group_id")
        action.add_argument("--json", action="store_true", help="print compact JSON")
    for action in (groups, show, analyze, suggest):
        action.add_argument("--db", type=Path, required=True)
    for action in (groups, show):
        action.add_argument("--limit", type=int, default=100, help="page size (1-100)")
        action.add_argument("--offset", type=int, default=0, help="rows to skip")

    parser_command = subcommands.add_parser(
        "parser", help="validate, test, or list parser definitions"
    )
    parser_actions = parser_command.add_subparsers(dest="action", required=True)
    parser_validate = parser_actions.add_parser(
        "validate", help="validate one JSON definition"
    )
    parser_validate.add_argument("definition", type=Path)
    parser_test = parser_actions.add_parser(
        "test", help="parse sample records without storing events"
    )
    parser_test.add_argument("definition", type=Path)
    parser_test.add_argument("file", type=Path)
    semantic = parser_actions.add_parser(
        "validate-semantics",
        help="compare parser output with independently labeled samples",
    )
    semantic.add_argument("definition", type=Path)
    semantic.add_argument("expectations", type=Path)
    semantic.add_argument(
        "--json", action="store_true", help="print a deterministic JSON report"
    )
    parser_list = parser_actions.add_parser(
        "list", help="list available parser IDs and versions"
    )
    parser_list.add_argument(
        "--parser-dir", type=Path, help="load approved local JSON definitions"
    )

    archive = subcommands.add_parser(
        "registry", help="inspect and manage approved parser versions"
    )
    actions = archive.add_subparsers(dest="action", required=True)
    for name in ("activate", "deactivate", "rollback", "history"):
        op = actions.add_parser(name, help=f"{name} for a registered parser")
        op.add_argument("parser_id")
        op.add_argument("--db", type=Path, required=True)
        if name == "history":
            op.add_argument("--limit", type=int, default=20)
            op.add_argument("--offset", type=int, default=0)
        else:
            if name == "activate":
                op.add_argument("version")
            op.add_argument(
                "--yes", action="store_true", help="confirm changes to future ingestion"
            )
            op.add_argument("--expected-revision", type=int)
            op.add_argument(
                "--request-id",
                help="alphanumeric retry key, requires --expected-revision",
            )
    listing = actions.add_parser("list", help="list registered versions")
    listing.add_argument("--parser-id")
    listing.add_argument("--limit", type=int, default=20)
    listing.add_argument("--offset", type=int, default=0)
    listing.add_argument("--db", type=Path, required=True)
    for name, help_text in (
        ("show", "show definition and approval history"),
        ("verify", "check stored definition bytes"),
        ("export", "write a verified definition to a new file"),
    ):
        action = actions.add_parser(name, help=help_text)
        action.add_argument("parser_id")
        action.add_argument("version")
        action.add_argument("--db", type=Path, required=True)
        if name == "export":
            action.add_argument("--output", type=Path, required=True)

    reprocess = subcommands.add_parser(
        "reprocess", help="review and derive events from retained samples"
    )
    operations = reprocess.add_subparsers(dest="operation", required=True)
    for name in ("preview", "confirm", "history", "show"):
        op = operations.add_parser(
            name,
            help={
                "preview": "review without saving",
                "confirm": "preview and interactively confirm",
                "history": "list committed batches",
                "show": "inspect a saved batch",
            }[name],
        )
        op.add_argument("--db", type=Path, required=True)
        if name in ("preview", "confirm"):
            op.add_argument("group_id")
            op.add_argument(
                "--parser", required=True, help="active registered parser ID"
            )
            op.add_argument("--parser-version", help="require this active version")
            op.add_argument(
                "--sample-id",
                action="append",
                help="select one retained ID (repeatable)",
            )
            op.add_argument(
                "--show-events",
                action="store_true",
                help="include sensitive event previews with raw logs",
            )
        elif name == "history":
            op.add_argument("--group-id")
            op.add_argument("--limit", type=int, default=20)
            op.add_argument("--offset", type=int, default=0)
        else:
            op.add_argument("batch_id")

    get_command = subcommands.add_parser("get", help="retrieve a stored event by ID")
    get_command.add_argument("event_id", help="ID of the stored event")
    get_command.add_argument(
        "--db", type=Path, required=True, help="SQLite event database"
    )

    verify_command = subcommands.add_parser(
        "verify", help="verify a stored event digest"
    )
    verify_command.add_argument("event_id", help="ID of the stored event")
    verify_command.add_argument(
        "--db", type=Path, required=True, help="SQLite event database"
    )

    search_command = subcommands.add_parser("search", help="filter stored events")
    search_command.add_argument(
        "--db", type=Path, required=True, help="SQLite event database"
    )
    for option in (
        "--parser",
        "--reprocessing-batch",
        "--source-ip",
        "--destination-ip",
        "--event-type",
        "--protocol",
        "--outcome",
        "--action",
    ):
        search_command.add_argument(option)
    for option in ("--source-port", "--destination-port", "--http-status"):
        search_command.add_argument(option, type=int)
    search_command.add_argument("--since", help="inclusive lower bound on event time")
    search_command.add_argument("--until", help="inclusive upper bound on event time")
    defaults = EventQuery()
    search_command.add_argument(
        "--limit", type=int, default=defaults.limit, help="page size (default: 100)"
    )
    search_command.add_argument(
        "--offset", type=int, default=defaults.offset, help="skip this many matches"
    )
    search_command.add_argument(
        "--count", action="store_true", help="count all matching events"
    )

    serve_command = subcommands.add_parser(
        "serve", help="run the local dashboard and API"
    )
    serve_command.add_argument(
        "--db", type=Path, required=True, help="SQLite event database"
    )
    serve_command.add_argument(
        "--port", type=int, default=8000, help="listen port (default: 8000)"
    )

    args = parser.parse_args(argv)
    if args.command in ("parse", "collect"):
        try:
            validate_window(args.batch_size, args.flush_ms)
        except ValueError as error:
            parser.error(str(error))
        if (
            args.command == "parse"
            and args.batch_size > 1
            and (args.db is None or not args.file.is_file())
        ):
            parse_command.error("batching requires --db and a regular input file")
        try:
            registry = _parse_registry(
                args, parse_command if args.command == "parse" else collect_command
            )
        except (OSError, sqlite3.Error, RegistryError) as error:
            return _storage_error(args.db, error)
    if args.command == "parse":
        return _parse_file(
            args.file,
            record_parser(args.parser, registry),
            args.db,
            batch_size=args.batch_size,
            flush_ms=args.flush_ms,
            retention=_retention_policy(args, parse_command),
        )
    if args.command == "collect":
        return _collect(
            args.db,
            args.transport,
            args.host,
            args.port,
            args.parser,
            registry,
            _retention_policy(args, collect_command),
            args.batch_size,
            args.flush_ms,
        )
    if args.command == "unknown":
        return _unknown_action(args, unknown_command)
    if args.command == "parser":
        return _parser_action(args, parser_command)
    if args.command == "registry":
        return _registry_action(args)
    if args.command == "reprocess":
        return _reprocess(args)
    if args.command == "get":
        return _get_event(args.event_id, args.db)
    if args.command == "verify":
        return _verify_event(args.event_id, args.db)
    if args.command == "search":
        try:
            query = EventQuery(
                parser=args.parser,
                reprocessing_batch=args.reprocessing_batch,
                source_ip=args.source_ip,
                destination_ip=args.destination_ip,
                source_port=args.source_port,
                destination_port=args.destination_port,
                event_type=args.event_type,
                protocol=args.protocol,
                outcome=args.outcome,
                http_status=args.http_status,
                action=args.action,
                since=args.since,
                until=args.until,
                limit=args.limit,
                offset=args.offset,
            )
        except ValueError as error:
            search_command.error(str(error))
        return _search(args.db, query, args.count)
    if args.command == "serve":
        if not 1 <= args.port <= 65535:
            serve_command.error("--port must be between 1 and 65535")
        return _serve(args.db, args.port)

    parser.print_help()
    return 0
