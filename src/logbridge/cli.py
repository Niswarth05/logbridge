"""Command-line entry point for LogBridge."""

import argparse
import json
import signal
import sqlite3
import sys
from collections.abc import Sequence
from contextlib import nullcontext
from importlib.metadata import version
from pathlib import Path

from logbridge.collector import DEFAULT_HOST, DEFAULT_PORT, CollectorError, collect_udp
from logbridge.parsers import ParseError
from logbridge.parsers.registry import PARSERS as _PARSERS
from logbridge.parsers.registry import record_parser
from logbridge.search import EventQuery, count_events, search_events
from logbridge.storage import (
    insert_event,
    load_event,
    open_event_database,
    verify_event,
)
from logbridge.tcp_collector import collect_tcp


def _display(value: str | Path) -> str:
    """Escape user-provided text for single-line diagnostics."""
    return ascii(str(value))[1:-1]


def _storage_error(path: Path, message: str) -> int:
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


def _parse_file(path: Path, parser_name: str, db_path: Path | None = None) -> int:
    """Stream successful records to stdout and report failures with line numbers."""
    parse_record = record_parser(parser_name, _PARSERS)
    display_path = _display(path)
    failed = False
    storage = open_event_database(db_path) if db_path is not None else nullcontext()
    try:
        if db_path is not None and db_path.exists() and path.samefile(db_path):
            return _storage_error(
                db_path, "input log and database must be different files"
            )
        with path.open("rb") as records, storage as database:
            for line_number, record in enumerate(records, start=1):
                try:
                    event = parse_record(record.decode("utf-8"))
                except UnicodeDecodeError:
                    message = "record is not valid UTF-8"
                except ParseError as error:
                    message = str(error)
                else:
                    event_json = json.dumps(event.to_dict())
                    if database is not None:
                        insert_event(database, str(event.event_id), event_json)
                    print(event_json)
                    continue

                print(
                    f"logbridge: {display_path}:{line_number}: {message}",
                    file=sys.stderr,
                )
                failed = True
    except sqlite3.Error as error:
        assert db_path is not None
        return _storage_error(db_path, str(error))
    except OSError as error:
        # Only the OS error text is used because it excludes the unescaped filename.
        print(f"logbridge: {display_path}: {error.strerror}", file=sys.stderr)
        return 1
    return int(failed)


def _get_event(event_id: str, db_path: Path) -> int:
    try:
        event_json = load_event(db_path, event_id)
    except (OSError, sqlite3.Error) as error:
        return _storage_error(db_path, str(error))
    if event_json is None:
        return _missing_event(event_id, db_path)
    print(event_json)
    return 0


def _verify_event(event_id: str, db_path: Path) -> int:
    try:
        status = verify_event(db_path, event_id)
    except (OSError, sqlite3.Error) as error:
        return _storage_error(db_path, f"event {event_id}: {error}")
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
                print(payload)
    except (OSError, sqlite3.Error) as error:
        return _storage_error(db_path, str(error))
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
    )
    return 0


def _collect(
    db_path: Path, transport: str, host: str, port: int, parser_name: str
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
            f"rejected={stats.rejected} dropped={stats.dropped}",
            file=sys.stderr,
        )
        return exit_code
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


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
        choices=(*_PARSERS, "auto"),
        required=True,
        help="parser to use, or auto to detect each record",
    )
    parse_command.add_argument(
        "--db", type=Path, help="store parsed events in this SQLite file"
    )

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
        choices=(*_PARSERS, "auto"),
        default="auto",
        help="parser to use, or auto to detect each message (default: auto)",
    )
    collect_command.add_argument(
        "--db", type=Path, required=True, help="SQLite event database"
    )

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

    serve_command = subcommands.add_parser("serve", help="run the local read-only API")
    serve_command.add_argument(
        "--db", type=Path, required=True, help="SQLite event database"
    )
    serve_command.add_argument(
        "--port", type=int, default=8000, help="listen port (default: 8000)"
    )

    args = parser.parse_args(argv)
    if args.command == "parse":
        return _parse_file(args.file, args.parser, args.db)
    if args.command == "collect":
        return _collect(args.db, args.transport, args.host, args.port, args.parser)
    if args.command == "get":
        return _get_event(args.event_id, args.db)
    if args.command == "verify":
        return _verify_event(args.event_id, args.db)
    if args.command == "search":
        try:
            query = EventQuery(
                parser=args.parser,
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
