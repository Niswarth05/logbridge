"""Command-line entry point for LogBridge."""

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from functools import partial
from importlib.metadata import version
from pathlib import Path
from typing import Any

from logbridge.event import Event
from logbridge.parsers import ParseError, Parser
from logbridge.parsers.nginx import NginxParser
from logbridge.parsers.ssh import SshParser
from logbridge.parsers.ufw import UfwParser

_PARSERS: dict[str, type[Parser[Any]]] = {
    UfwParser.parser_id: UfwParser,
    SshParser.parser_id: SshParser,
    NginxParser.parser_id: NginxParser,
}


def _parse_auto(raw_log: str, parsers: Sequence[Parser[Any]]) -> Event:
    """Parse an original record using its sole matching detector."""
    matches = [parser for parser in parsers if parser.detect(raw_log)]
    if not matches:
        raise ParseError("unrecognized format")
    if len(matches) > 1:
        names = ", ".join(sorted(parser.parser_id for parser in matches))
        raise ParseError(f"ambiguous format: {names}")
    return matches[0].parse(raw_log)


def _parse_file(path: Path, parser_name: str) -> int:
    """Stream successful records to stdout and report failures with line numbers."""
    parse_record: Callable[[str], Event]
    if parser_name == "auto":
        parsers = tuple(parser_type() for parser_type in _PARSERS.values())
        parse_record = partial(_parse_auto, parsers=parsers)
    else:
        parse_record = _PARSERS[parser_name]().parse

    display_path = ascii(str(path))[1:-1]
    failed = False
    try:
        with path.open("rb") as records:
            for line_number, record in enumerate(records, start=1):
                try:
                    event = parse_record(record.decode("utf-8"))
                except UnicodeDecodeError:
                    message = "record is not valid UTF-8"
                except ParseError as error:
                    message = str(error)
                else:
                    print(json.dumps(event.to_dict()))
                    continue

                print(
                    f"logbridge: {display_path}:{line_number}: {message}",
                    file=sys.stderr,
                )
                failed = True
    except OSError as error:
        # Only the OS error text is used because it excludes the unescaped filename.
        print(f"logbridge: {display_path}: {error.strerror}", file=sys.stderr)
        return 1
    return int(failed)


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
    args = parser.parse_args(argv)
    if args.command == "parse":
        return _parse_file(args.file, args.parser)

    parser.print_help()
    return 0
