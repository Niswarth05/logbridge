"""Contracts for detection, source field extraction, and normalization."""

from abc import ABC, abstractmethod
from typing import ClassVar, Generic, TypeVar

from logbridge.event import Event

_Extracted = TypeVar("_Extracted")


class ParseError(ValueError):
    """A record cannot be parsed. Messages should be safe to show to users."""


class Parser(ABC, Generic[_Extracted]):
    """An identified, versioned parser for a single raw log record."""

    parser_id: ClassVar[str]
    version: ClassVar[str]

    @abstractmethod
    def detect(self, raw_log: str) -> bool:
        """Recognize a record by its structure independently of other records."""

    def recognizes_incomplete(self, raw_log: str) -> bool:
        """Exclude a known partial layout from discovery after all detectors miss."""
        return False

    @abstractmethod
    def extract(self, raw_log: str) -> _Extracted:
        """Extract source data, raising ParseError for unusable records."""

    @abstractmethod
    def normalize(self, raw_log: str, extracted: _Extracted) -> Event:
        """Map extracted data to an Event and retain validation warnings."""

    def parse(self, raw_log: str) -> Event:
        """Extract and normalize a record while preserving the original text."""
        return self.normalize(raw_log, self.extract(raw_log))
