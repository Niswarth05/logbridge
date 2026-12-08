"""Extract length-prefixed or LF-delimited messages from a TCP byte stream."""

from collections.abc import Iterator
from typing import Literal


class FramingError(ValueError):
    """The stream cannot be framed within the configured message limit."""


class TcpFramer:
    """Decode one TCP connection incrementally, leaving payload bytes intact."""

    def __init__(self, max_message_bytes: int) -> None:
        if type(max_message_bytes) is not int or max_message_bytes <= 0:
            raise ValueError("maximum message size must be a positive integer")
        self._limit = max_message_bytes
        self._max_count_digits = len(str(max_message_bytes))
        self._buffer = bytearray()
        self._mode: Literal["detect", "line", "counted"] = "detect"
        self._length = 0

    @property
    def has_pending(self) -> bool:
        """Return whether EOF would leave an incomplete frame."""
        return self._mode != "detect" or bool(self._buffer)

    def feed(self, chunk: bytes) -> Iterator[bytes]:
        """Yield complete messages, excluding count prefixes and line trailers.

        Exhaust the iterator before giving it another chunk. After a framing
        error the caller should close the connection.
        """
        data = memoryview(chunk)
        offset = 0
        while offset < len(data):
            if self._mode == "detect":
                offset = self._detect(data, offset)
                if offset == len(data):
                    return

            if self._mode == "counted":
                remaining = self._length - len(self._buffer)
                end = min(len(data), offset + remaining)
                self._buffer.extend(data[offset:end])
                offset = end
                if len(self._buffer) == self._length:
                    yield self._complete()
                continue

            separator = chunk.find(b"\n", offset)
            end = len(data) if separator < 0 else separator
            trailing_cr = (
                data[end - 1] == 13 if end > offset else self._buffer.endswith(b"\r")
            )
            if len(self._buffer) + end - offset > self._limit + trailing_cr:
                raise FramingError("Delimited message exceeds the message size limit.")
            self._buffer.extend(data[offset:end])
            if separator < 0:
                return
            if trailing_cr:
                self._buffer.pop()
            offset = separator + 1
            yield self._complete()

    def _detect(self, data: memoryview, start: int) -> int:
        end = start
        last_digit = start + self._limit - len(self._buffer)
        while end < len(data) and 48 <= data[end] <= 57:
            end += 1
            if end > last_digit:
                raise FramingError("Frame prefix exceeds the message size limit.")
        self._buffer.extend(data[start:end])
        if end == len(data):
            return end
        if data[end] != 32 or not self._buffer:
            self._mode = "line"
            return end

        if self._buffer[0] == 48:
            raise FramingError("Octet count must start with a non-zero digit.")
        if len(self._buffer) > self._max_count_digits:
            raise FramingError("Octet count exceeds the message size limit.")
        self._length = int(self._buffer)
        if self._length > self._limit:
            raise FramingError("Octet count exceeds the message size limit.")
        self._buffer.clear()
        self._mode = "counted"
        return end + 1

    def _complete(self) -> bytes:
        payload = bytes(self._buffer)
        self._buffer.clear()
        self._mode = "detect"
        return payload
