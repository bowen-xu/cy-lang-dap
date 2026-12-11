"""DAP Content-Length byte-stream framing encoder and decoder."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import BinaryIO, cast

__all__: list[str] = [
    "DapProtocolError",
    "encode_dap_message",
    "read_dap_message",
    "write_dap_message",
]


class DapProtocolError(Exception):
    """Raised when a DAP frame header or JSON payload violates the protocol."""


def encode_dap_message(message: Mapping[str, object]) -> bytes:
    """Encode a single DAP message dict into bytes with a Content-Length header.

    Args:
        message: Outgoing DAP request, response, or event dict.

    Returns:
        Protocol-compliant byte frame.
    """
    body = json.dumps(dict(message), ensure_ascii=False).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    return header + body


def write_dap_message(stream: BinaryIO, message: Mapping[str, object]) -> None:
    """Write a single DAP message to a binary output stream and flush immediately.

    Args:
        stream: Target binary output stream.
        message: Outgoing DAP request, response, or event dict.
    """
    _ = stream.write(encode_dap_message(message))
    stream.flush()


def read_dap_message(stream: BinaryIO) -> dict[str, object] | None:
    """Read and decode the next DAP message from a binary input stream.

    Args:
        stream: Source binary input stream.

    Returns:
        Decoded message dict, or ``None`` on clean EOF at a frame boundary.

    Raises:
        DapProtocolError: On missing/invalid Content-Length, truncation, or invalid JSON.
    """
    content_length: int | None = None
    saw_header_bytes = False
    while True:
        line = stream.readline()
        if not line:
            if not saw_header_bytes:
                return None
            raise DapProtocolError("unexpected EOF while reading DAP headers")
        saw_header_bytes = True
        if line in (b"\r\n", b"\n"):
            break
        decoded_line = line.decode("ascii", errors="replace").strip()
        if not decoded_line:
            break
        key, sep, raw_value = decoded_line.partition(":")
        if not sep:
            raise DapProtocolError(f"malformed DAP header line: {decoded_line!r}")
        if key.strip().lower() == "content-length":
            try:
                content_length = int(raw_value.strip())
            except ValueError as error:
                raise DapProtocolError(
                    f"invalid Content-Length value: {raw_value.strip()!r}"
                ) from error

    if content_length is None or content_length < 0:
        raise DapProtocolError("missing or negative Content-Length in DAP header")

    body = _read_exact(stream, content_length)
    try:
        parsed = cast(object, json.loads(body.decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise DapProtocolError("invalid UTF-8 JSON payload in DAP frame") from error
    if not isinstance(parsed, dict):
        raise DapProtocolError("DAP JSON payload root must be an object")
    return cast(dict[str, object], parsed)


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    """Read an exact number of bytes from a binary stream, raising on premature EOF."""
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise DapProtocolError(
                f"unexpected EOF in DAP payload: needed {size} bytes, missing {remaining}"
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)
