"""Parse OpenSSH password and public-key authentication attempts."""

import re
from dataclasses import dataclass
from ipaddress import ip_address

from logbridge.event import Event
from logbridge.normalization import (
    convert_field,
    normalize_iso_timestamp,
    parse_port,
    split_syslog_timestamp,
)
from logbridge.parsers import ParseError, Parser

_TAGGED_MESSAGE = re.compile(
    r"(?:(?P<hostname>[A-Za-z0-9_.-]+)[ \t]+)?"
    r"sshd(?:-session)?(?:\[[0-9]+\])?:[ \t]+(?P<message>.*)"
)
_ATTEMPT_PREFIX = r"(?P<status>Accepted|Failed)[ \t]+(?P<method>password|publickey)"
_ATTEMPT_START = re.compile(_ATTEMPT_PREFIX + r"(?=[ \t]|$)")
_ATTEMPT = re.compile(
    _ATTEMPT_PREFIX + r"[ \t]+for[ \t]+(?P<invalid_user>invalid[ \t]+user[ \t]+)?"
    r"(?P<username>\S+)[ \t]+from[ \t]+(?P<address>\S+)[ \t]+"
    r"port[ \t]+(?P<port>\S+)[ \t]+ssh2(?::[ \t]+(?P<key_description>\S.*))?"
)


@dataclass(frozen=True, slots=True)
class SshRecord:
    """Source values for a single sshd authentication attempt."""

    status: str
    method: str
    username: str
    address: str
    port: str
    invalid_user: bool | None
    key_description: str | None
    original_timestamp: str | None
    timestamp_warning: str | None


class SshParser(Parser[SshRecord]):
    """Parse authentication attempts tagged sshd or sshd-session."""

    parser_id = "ssh"
    version = "0.1.2"

    def recognizes_incomplete(self, raw_log: str) -> bool:
        """Recognize an authentication attempt even if its tail is incomplete."""
        timestamp, _, remainder = split_syslog_timestamp(raw_log.rstrip("\r\n"))
        tagged = _TAGGED_MESSAGE.fullmatch(remainder)
        return (
            tagged is not None
            and (tagged["hostname"] is None or timestamp is not None)
            and _ATTEMPT_START.match(tagged["message"]) is not None
        )

    def detect(self, raw_log: str) -> bool:
        """Recognize a supported OpenSSH program tag and authentication attempt."""
        try:
            self.extract(raw_log)
        except ParseError:
            return False
        return True

    def extract(self, raw_log: str) -> SshRecord:
        """Extract a tagged SSH2 attempt without converting network fields."""
        line = raw_log.removesuffix("\n").removesuffix("\r")
        if "\n" in line or "\r" in line:
            raise ParseError("Expected a single log record.")

        timestamp, warning, remainder = split_syslog_timestamp(line)
        tagged = _TAGGED_MESSAGE.fullmatch(remainder)
        if tagged is None or (tagged["hostname"] is not None and timestamp is None):
            raise ParseError("Expected an sshd or sshd-session program tag.")

        attempt = _ATTEMPT.fullmatch(tagged["message"].rstrip(" \t"))
        if attempt is None or (
            attempt["key_description"] is not None and attempt["method"] != "publickey"
        ):
            raise ParseError("Expected a supported sshd authentication attempt.")

        return SshRecord(
            status=attempt["status"],
            method=attempt["method"],
            username=attempt["username"],
            address=attempt["address"],
            port=attempt["port"],
            invalid_user=True if attempt["invalid_user"] else None,
            key_description=attempt["key_description"],
            original_timestamp=timestamp,
            timestamp_warning=warning,
        )

    def normalize(self, raw_log: str, extracted: SshRecord) -> Event:
        """Map the attempt outcome and client endpoint into a LogBridge event."""
        warnings: list[str] = []
        timestamp = None
        if extracted.timestamp_warning is not None:
            warnings.append(extracted.timestamp_warning)
        elif extracted.original_timestamp is not None:
            timestamp, timestamp_warnings = normalize_iso_timestamp(
                extracted.original_timestamp
            )
            warnings.extend(timestamp_warnings)

        fields: dict[str, list[str | None]] = {
            "source_ip": [extracted.address],
            "source_port": [extracted.port],
        }
        source_ip = convert_field(fields, warnings, "source_ip", ip_address)
        source_port = convert_field(fields, warnings, "source_port", parse_port)
        if extracted.key_description is not None:
            fields["public_key_description"] = [extracted.key_description]

        return Event(
            raw_log=raw_log,
            category="authentication",
            event_type="login",
            source_type="openssh",
            parser_id=self.parser_id,
            parser_version=self.version,
            original_timestamp=extracted.original_timestamp,
            normalized_timestamp=timestamp,
            source_ip=source_ip,
            source_port=source_port,
            outcome="success" if extracted.status == "Accepted" else "failure",
            username=extracted.username,
            auth_method=extracted.method,
            invalid_user=extracted.invalid_user,
            unmapped_fields={name: tuple(values) for name, values in fields.items()},
            validation_warnings=tuple(warnings),
        )
