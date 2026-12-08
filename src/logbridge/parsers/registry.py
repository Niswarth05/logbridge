"""Parsers available to the command line and local API."""

from collections.abc import Callable, Mapping, Sequence
from functools import partial
from typing import Any

from logbridge.event import Event
from logbridge.parsers import ParseError, Parser
from logbridge.parsers.nginx import NginxParser
from logbridge.parsers.ssh import SshParser
from logbridge.parsers.ufw import UfwParser

PARSERS: dict[str, type[Parser[Any]]] = {
    parser.parser_id: parser for parser in (UfwParser, SshParser, NginxParser)
}


def _parse_auto(raw_log: str, parsers: Sequence[Parser[Any]]) -> Event:
    matches = [parser for parser in parsers if parser.detect(raw_log)]
    if not matches:
        raise ParseError("unrecognized format")
    if len(matches) > 1:
        names = ", ".join(sorted(parser.parser_id for parser in matches))
        raise ParseError(f"ambiguous format: {names}")
    return matches[0].parse(raw_log)


def record_parser(
    parser_name: str, registry: Mapping[str, type[Parser[Any]]] = PARSERS
) -> Callable[[str], Event]:
    """Select an explicit parser or detect the format of each original record."""
    if parser_name == "auto":
        parsers = tuple(parser_type() for parser_type in registry.values())
        return partial(_parse_auto, parsers=parsers)
    return registry[parser_name]().parse
