"""Closed, whole-name vocabulary. No value or substring can authorize a role."""

import re

ADDRESS_KEYS = {
    "SRC": "source_ip",
    "SRC_IP": "source_ip",
    "SOURCE_IP": "source_ip",
    "DST": "destination_ip",
    "DST_IP": "destination_ip",
    "DESTINATION_IP": "destination_ip",
}
EPOCH_KEYS = {
    "UNIX_SECONDS": "unix_seconds",
    "EPOCH_SECONDS": "unix_seconds",
    "TIMESTAMP_SECONDS": "unix_seconds",
    "UNIX_MS": "unix_milliseconds",
    "UNIX_MILLISECONDS": "unix_milliseconds",
    "EPOCH_MILLISECONDS": "unix_milliseconds",
    "TIMESTAMP_MS": "unix_milliseconds",
    "TIMESTAMP_MILLISECONDS": "unix_milliseconds",
}
ALIASES = {
    "source_ip": (
        "SRCADDR",
        "SRC_ADDR",
        "SRC_ADDRESS",
        "SOURCE_ADDRESS",
        "IP_SRC",
        "SRCIP",
    ),
    "destination_ip": (
        "DSTADDR",
        "DST_ADDR",
        "DST_ADDRESS",
        "DESTINATION_ADDRESS",
        "IP_DST",
        "DSTIP",
    ),
    "source_port": ("SPT", "SPORT", "SRC_PORT", "SOURCE_PORT", "SRCPORT"),
    "destination_port": ("DPT", "DPORT", "DST_PORT", "DESTINATION_PORT", "DSTPORT"),
    "network_protocol": (
        "PROTO",
        "PROTOCOL",
        "NETWORK_PROTOCOL",
        "TRANSPORT_PROTOCOL",
        "NETWORK_TRANSPORT",
    ),
    "action": ("ACTION", "ACT", "FIREWALL_ACTION"),
    "outcome": (
        "AUTH_OUTCOME",
        "AUTH_RESULT",
        "AUTHENTICATION_OUTCOME",
        "AUTHENTICATION_RESULT",
    ),
    "http_status": (
        "HTTP_STATUS",
        "HTTP_STATUS_CODE",
        "HTTP_RESPONSE_STATUS",
        "HTTP_RESPONSE_STATUS_CODE",
    ),
    "original_timestamp": ("TIMESTAMP", "EVENT_TIMESTAMP", "EVENT_TIME", *EPOCH_KEYS),
}
TARGETS = {**ADDRESS_KEYS, **{k: t for t, keys in ALIASES.items() for k in keys}}
_DOTTED = {
    "SOURCE.IP": "SOURCE_IP",
    "DESTINATION.IP": "DESTINATION_IP",
    "SOURCE.PORT": "SOURCE_PORT",
    "DESTINATION.PORT": "DESTINATION_PORT",
    "NETWORK.TRANSPORT": "NETWORK_TRANSPORT",
    "HTTP.RESPONSE.STATUS_CODE": "HTTP_RESPONSE_STATUS_CODE",
}
ZEEK = {
    "id.orig_h": "source_ip",
    "id.resp_h": "destination_ip",
    "id.orig_p": "source_port",
    "id.resp_p": "destination_port",
}
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def canonical(key: str) -> str:
    """Normalize single ASCII boundaries. Dotted paths require an exact allowlist."""
    if not key.isascii() or len(key) > 64:
        return ""
    upper = key.upper()
    if "." in upper:
        return _DOTTED.get(upper, upper)
    if upper in TARGETS:
        return upper
    # A hyphenated short auth prefix can also refer to authorization.
    if upper.startswith("AUTH-"):
        return upper
    return _CAMEL.sub("_", key).upper().replace("-", "_").replace(" ", "_")
