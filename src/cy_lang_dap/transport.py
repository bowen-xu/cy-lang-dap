"""DAP 标准 Content-Length 字节流帧编码与解码传输工具。"""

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
    """表示 DAP 帧头或 JSON 负载不符合协议格式。"""


def encode_dap_message(message: Mapping[str, object]) -> bytes:
    """将单条 DAP 消息字典编码为带 Content-Length 帧头的字节串。

    Args:
        message: 待发送的 DAP 请求、响应或事件字典。

    Returns:
        符合 DAP 规范的字节帧。
    """
    body = json.dumps(dict(message), ensure_ascii=False).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    return header + body


def write_dap_message(stream: BinaryIO, message: Mapping[str, object]) -> None:
    """将单条 DAP 消息写入二进制输出流并立即刷新。

    Args:
        stream: 目标二进制输出流。
        message: 待发送的 DAP 消息字典。
    """
    _ = stream.write(encode_dap_message(message))
    stream.flush()


def read_dap_message(stream: BinaryIO) -> dict[str, object] | None:
    """从二进制输入流读取并解码下一条 DAP 消息。

    Args:
        stream: 源二进制输入流。

    Returns:
        解码后的消息字典；当流在帧边界处正常到达 EOF 时返回 ``None``。

    Raises:
        DapProtocolError: 缺少 Content-Length 头、长度非法、流中途截断或 JSON 无效。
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
    """从二进制流精确读取指定字节数，不足时抛出协议错误。"""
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
