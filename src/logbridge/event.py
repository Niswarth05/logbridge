"""Source-independent event data and JSON serialization."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address
from types import MappingProxyType
from uuid import UUID, uuid4

IPAddress = IPv4Address | IPv6Address


@dataclass(frozen=True, slots=True, kw_only=True)
class Event:
    """A normalized event with original evidence and parser provenance."""

    raw_log: str
    category: str
    event_type: str
    source_type: str
    parser_id: str
    parser_version: str
    event_id: UUID = field(default_factory=uuid4)
    processed_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    original_timestamp: str | None = None
    normalized_timestamp: datetime | None = None
    source_ip: IPAddress | None = None
    destination_ip: IPAddress | None = None
    source_port: int | None = None
    destination_port: int | None = None
    network_protocol: str | None = None
    action: str | None = None
    outcome: str | None = None
    input_interface: str | None = None
    output_interface: str | None = None
    unmapped_fields: Mapping[str, tuple[str | None, ...]] = field(default_factory=dict)
    unmapped_tokens: tuple[str, ...] = ()
    validation_warnings: tuple[str, ...] = ()
    username: str | None = None
    auth_method: str | None = None
    invalid_user: bool | None = None
    http_method: str | None = None
    request_target: str | None = None
    http_version: str | None = None
    http_status: int | None = None
    response_body_bytes: int | None = None
    referer: str | None = None
    user_agent: str | None = None
    definition_sha256: str | None = None
    registry_revision: int | None = None

    def __post_init__(self) -> None:
        """Validate core invariants and take an immutable source-field snapshot."""
        for name in (
            "raw_log",
            "category",
            "event_type",
            "source_type",
            "parser_id",
            "parser_version",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be nonempty text")
        if not isinstance(self.event_id, UUID):
            raise ValueError("event_id must be a UUID")

        if self.registry_revision is not None or self.definition_sha256 is not None:
            if (
                type(self.registry_revision) is not int
                or self.registry_revision < 1
                or not isinstance(self.definition_sha256, str)
                or len(self.definition_sha256) != 64
                or any(c not in "0123456789abcdef" for c in self.definition_sha256)
            ):
                raise ValueError(
                    "Registered parser provenance requires a SHA-256 digest and positive revision"
                )

        for name in ("source_ip", "destination_ip"):
            address = getattr(self, name)
            if address is not None and not isinstance(
                address, (IPv4Address, IPv6Address)
            ):
                raise ValueError(f"{name} must be an IPv4 or IPv6 address")
        for name in ("source_port", "destination_port"):
            port = getattr(self, name)
            if port is not None and (type(port) is not int or not 0 <= port <= 65535):
                raise ValueError(f"{name} must be an integer between 0 and 65535")

        processed_at = _as_utc(self.processed_at, "processed_at")
        object.__setattr__(self, "processed_at", processed_at)
        if self.original_timestamp is not None and (
            not isinstance(self.original_timestamp, str)
            or not self.original_timestamp.strip()
        ):
            raise ValueError("original_timestamp must be nonempty text when present")
        if self.normalized_timestamp is not None:
            if self.original_timestamp is None:
                raise ValueError("normalized_timestamp requires an original timestamp")
            object.__setattr__(
                self,
                "normalized_timestamp",
                _as_utc(self.normalized_timestamp, "normalized_timestamp"),
            )

        fields = {name: tuple(values) for name, values in self.unmapped_fields.items()}
        object.__setattr__(self, "unmapped_fields", MappingProxyType(fields))
        object.__setattr__(self, "unmapped_tokens", tuple(self.unmapped_tokens))
        object.__setattr__(self, "validation_warnings", tuple(self.validation_warnings))

    def to_dict(self) -> dict[str, object]:
        """Return JSON-compatible values, including UTC timestamp strings."""
        timestamp = self.normalized_timestamp
        timestamp_text = timestamp.isoformat() if timestamp is not None else None
        data: dict[str, object] = {
            "event_id": str(self.event_id),
            "raw_log": self.raw_log,
            "category": self.category,
            "event_type": self.event_type,
            "source_type": self.source_type,
            "original_timestamp": self.original_timestamp,
            "normalized_timestamp": timestamp_text,
            "source_ip": str(self.source_ip) if self.source_ip is not None else None,
            "destination_ip": (
                str(self.destination_ip) if self.destination_ip is not None else None
            ),
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "network_protocol": self.network_protocol,
            "action": self.action,
            "outcome": self.outcome,
            "input_interface": self.input_interface,
            "output_interface": self.output_interface,
            "parser_id": self.parser_id,
            "parser_version": self.parser_version,
            "processed_at": self.processed_at.isoformat(),
            "unmapped_fields": {
                name: list(values) for name, values in self.unmapped_fields.items()
            },
            "unmapped_tokens": list(self.unmapped_tokens),
            "validation_warnings": list(self.validation_warnings),
        }
        for name in (
            "username",
            "auth_method",
            "invalid_user",
            "http_method",
            "request_target",
            "http_version",
            "http_status",
            "response_body_bytes",
            "referer",
            "user_agent",
            "definition_sha256",
            "registry_revision",
        ):
            value = getattr(self, name)
            if value is not None:
                data[name] = value
        return data


def _as_utc(value: datetime, name: str) -> datetime:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")
    try:
        return value.astimezone(UTC)
    except OverflowError as exc:
        raise ValueError(f"{name} falls outside the supported UTC range") from exc
