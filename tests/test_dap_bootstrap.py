"""Unit tests for Cy DAP frame transport and handshake lifecycle."""

from __future__ import annotations

import io
import subprocess
import sys
from pathlib import Path

import pytest

from cy_lang_dap import (
    CyDebugAdapterServer,
    DapProtocolError,
    encode_dap_message,
    read_dap_message,
)


def _drain_messages(raw: bytes) -> list[dict[str, object]]:
    buffer = io.BytesIO(raw)
    items: list[dict[str, object]] = []
    while True:
        msg = read_dap_message(buffer)
        if msg is None:
            break
        items.append(msg)
    return items


def test_frame_roundtrip_preserves_unicode_payload() -> None:
    payload: dict[str, object] = {
        "seq": 1,
        "type": "event",
        "event": "output",
        "body": {"output": "你好，Cy 调试器！\n"},
    }
    encoded = encode_dap_message(payload)
    decoded = read_dap_message(io.BytesIO(encoded))
    assert decoded == payload


def test_read_dap_message_rejects_missing_content_length() -> None:
    malformed = b"X-Custom: 123\r\n\r\n{}"
    with pytest.raises(DapProtocolError):
        _ = read_dap_message(io.BytesIO(malformed))


def test_in_memory_initialize_exposes_cy_exception_filters() -> None:
    request_bytes = b"".join(
        [
            encode_dap_message(
                {
                    "seq": 1,
                    "type": "request",
                    "command": "initialize",
                    "arguments": {"adapterID": "cy"},
                }
            ),
            encode_dap_message(
                {
                    "seq": 2,
                    "type": "request",
                    "command": "disconnect",
                    "arguments": {},
                }
            ),
        ]
    )
    reader = io.BytesIO(request_bytes)
    writer = io.BytesIO()
    server = CyDebugAdapterServer()
    server.serve_streams(reader, writer)

    messages = _drain_messages(writer.getvalue())
    assert len(messages) == 3
    init_resp, init_event, disconnect_resp = messages
    assert init_resp["type"] == "response"
    assert init_resp["command"] == "initialize"
    assert init_resp["success"] is True
    body = init_resp["body"]
    assert isinstance(body, dict)
    filters = body["exceptionBreakpointFilters"]
    assert isinstance(filters, list)
    filter_ids = [item["filter"] for item in filters if isinstance(item, dict)]
    assert filter_ids == ["raised", "uncaught"]
    assert init_event["type"] == "event"
    assert init_event["event"] == "initialized"
    assert disconnect_resp["command"] == "disconnect"
    assert disconnect_resp["success"] is True


def test_stdio_cli_handshake_exits_cleanly() -> None:
    dap_root = Path(__file__).resolve().parents[1]
    request_bytes = b"".join(
        [
            encode_dap_message(
                {
                    "seq": 1,
                    "type": "request",
                    "command": "initialize",
                    "arguments": {"adapterID": "cy"},
                }
            ),
            encode_dap_message(
                {
                    "seq": 2,
                    "type": "request",
                    "command": "disconnect",
                    "arguments": {},
                }
            ),
        ]
    )
    completed = subprocess.run(
        [sys.executable, "-m", "cy_lang_dap", "--stdio"],
        input=request_bytes,
        capture_output=True,
        cwd=dap_root,
        env={"PYTHONPATH": f"{dap_root / 'src'}:{dap_root.parent}", "PATH": ""},
        timeout=10,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr.decode("utf-8", errors="replace")
    messages = _drain_messages(completed.stdout)
    assert [m.get("command") or m.get("event") for m in messages] == [
        "initialize",
        "initialized",
        "disconnect",
    ]
