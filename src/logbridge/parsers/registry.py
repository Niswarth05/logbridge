"""Parsers available to the command line and local API."""

from collections.abc import Callable, Mapping, Sequence
from functools import partial
from os import scandir
from pathlib import Path
from typing import Any, TypeAlias

from logbridge.event import Event
from logbridge.parsers import ParseError, Parser
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.parsers.definition import (
    DefinitionError,
    ParserDefinition,
    load_definition,
)
from logbridge.parsers.nginx import NginxParser
from logbridge.parsers.ssh import SshParser
from logbridge.parsers.ufw import UfwParser

PARSERS: dict[str, type[Parser[Any]]] = {
    parser.parser_id: parser for parser in (UfwParser, SshParser, NginxParser)
}
ParserFactory: TypeAlias = Callable[[], Parser[Any]]
ParserRegistry: TypeAlias = Mapping[str, ParserFactory]
MAX_CUSTOM_PARSERS = 64
MAX_DIRECTORY_ENTRIES = 256


class UnrecognizedFormat(ParseError):
    """No enabled detector matched. A matched parser's failure is distinct."""

    def __init__(self) -> None:
        super().__init__("unrecognized format")


def load_custom_definition(
    path: Path, builtins: ParserRegistry = PARSERS
) -> ParserDefinition:
    """Validate one definition and protect the active built-in identifiers."""
    definition = load_definition(path)
    if definition.parser_id in builtins or definition.parser_id in PARSERS:
        raise DefinitionError(
            f"parser ID {definition.parser_id!r} is reserved for a built-in"
        )
    return definition


def load_parser_registry(
    directory: Path | None = None, builtins: ParserRegistry = PARSERS
) -> dict[str, ParserFactory]:
    """Return the built-ins plus definitions from an explicitly selected directory."""
    registry = dict(builtins)
    if directory is None:
        return registry

    paths: list[Path] = []
    with scandir(directory) as entries:
        for count, entry in enumerate(entries, 1):
            if count > MAX_DIRECTORY_ENTRIES:
                raise DefinitionError("parser directory exceeds 256 entries")
            if entry.name.endswith(".json"):
                if len(paths) == MAX_CUSTOM_PARSERS:
                    raise DefinitionError(
                        "parser directory exceeds 64 JSON definitions"
                    )
                paths.append(directory / entry.name)
    for path in sorted(paths):
        try:
            definition = load_custom_definition(path, builtins)
        except (DefinitionError, OSError) as error:
            raise DefinitionError(f"{path.name!r}: {error}") from error
        if definition.parser_id in registry:
            raise DefinitionError(
                f"{path.name!r}: duplicate parser ID {definition.parser_id!r}"
            )
        registry[definition.parser_id] = partial(DeclarativeParser, definition)
    return registry


def _parse_auto(raw_log: str, parsers: Sequence[Parser[Any]]) -> Event:
    matches = [parser for parser in parsers if parser.detect(raw_log)]
    if not matches:
        # Strict detectors may require the entire record. Keep the existing
        # diagnostic for partial layouts without offering them for discovery.
        if not raw_log.strip() or any(
            parser.recognizes_incomplete(raw_log)
            for parser in parsers
            if isinstance(parser, Parser)
        ):
            raise ParseError("unrecognized format")
        raise UnrecognizedFormat()
    if len(matches) > 1:
        names = ", ".join(sorted(parser.parser_id for parser in matches))
        raise ParseError(f"ambiguous format: {names}")
    return matches[0].parse(raw_log)


def record_parser(
    parser_name: str, registry: ParserRegistry = PARSERS
) -> Callable[[str], Event]:
    """Select an explicit parser or detect the format of each original record."""
    if parser_name == "auto":
        parsers = tuple(factory() for factory in registry.values())
        if len(parsers) <= len(PARSERS):
            return partial(_parse_auto, parsers=parsers)
        return _prefix_selection(parsers)
    return registry[parser_name]().parse


def _prefix_selection(parsers: Sequence[Parser[Any]]) -> Callable[[str], Event]:
    """Shortlist only detectors whose mandatory literal prefix proves exclusion."""
    always = []
    buckets: dict[int, dict[str, list[Parser[Any]]]] = {}
    for parser in parsers:
        if (
            isinstance(parser, DeclarativeParser)
            and type(parser).detect is DeclarativeParser.detect
            and type(parser).recognizes_incomplete is Parser.recognizes_incomplete
            and parser.definition.schema_version == 1
            and parser.definition.prefix
        ):
            prefix = parser.definition.prefix
            buckets.setdefault(len(prefix), {}).setdefault(prefix, []).append(parser)
        else:
            always.append(parser)
    # With diverse prefix lengths, scanning is cheaper than repeated slicing.
    if not buckets or len(buckets) > 8:
        return partial(_parse_auto, parsers=parsers)

    def select(raw: str) -> Event:
        candidates = always
        for width, by_prefix in buckets.items():
            if matches := by_prefix.get(raw[:width]):
                candidates = candidates + matches
        return _parse_auto(raw, candidates)

    return select
