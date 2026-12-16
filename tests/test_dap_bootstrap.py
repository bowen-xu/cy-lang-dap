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
from cy_lang_dap.formatters import (
    cy_dict_summary,
    cy_list_summary,
    cy_set_summary,
    cy_str_summary,
    lldb_memory,
    register_cy_formatters,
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


class _FakeDebugger:
    """Capture LLDB commands emitted by ``register_cy_formatters``."""

    commands: list[str]

    def __init__(self) -> None:
        self.commands = []

    def HandleCommand(self, command: str) -> None:  # noqa: N802
        self.commands.append(command)


class _FakeSBError:
    def Success(self) -> bool:  # noqa: N802
        return True


class _FakeLldbModule:
    def SBError(self) -> _FakeSBError:  # noqa: N802
        return _FakeSBError()


class _FakeSBType:
    _name: str
    _byte_size: int
    _pointee: _FakeSBType | None

    def __init__(
        self,
        name: str,
        *,
        byte_size: int = 8,
        pointee: _FakeSBType | None = None,
    ) -> None:
        self._name = name
        self._byte_size = byte_size
        self._pointee = pointee

    def IsValid(self) -> bool:  # noqa: N802
        return True

    def GetName(self) -> str:  # noqa: N802
        return self._name

    def IsPointerType(self) -> bool:  # noqa: N802
        return self._pointee is not None

    def GetPointeeType(self) -> _FakeSBType | None:  # noqa: N802
        return self._pointee

    def GetByteSize(self) -> int:  # noqa: N802
        return self._byte_size


class _FakeSBProcess:
    _memory: dict[int, bytes]

    def __init__(self, memory: dict[int, bytes]) -> None:
        self._memory = memory

    def ReadMemory(self, address: int, size: int, _error: object) -> bytes:  # noqa: N802
        blob = self._memory[address]
        return blob[:size]


class _FakeSBValue:
    _name: str
    _type: _FakeSBType
    _signed: int
    _unsigned: int
    _value_text: str
    _children: dict[str, _FakeSBValue]
    _process: _FakeSBProcess | None
    _address_values: dict[int, _FakeSBValue]

    def __init__(
        self,
        name: str,
        sbtype: _FakeSBType,
        *,
        signed: int = 0,
        unsigned: int = 0,
        value_text: str = "",
        children: dict[str, _FakeSBValue] | None = None,
        process: _FakeSBProcess | None = None,
        address_values: dict[int, _FakeSBValue] | None = None,
    ) -> None:
        self._name = name
        self._type = sbtype
        self._signed = signed
        self._unsigned = unsigned
        self._value_text = value_text
        self._children = children or {}
        self._process = process
        self._address_values = address_values or {}

    def IsValid(self) -> bool:  # noqa: N802
        return True

    def GetNonSyntheticValue(self) -> _FakeSBValue:  # noqa: N802
        return self

    def GetName(self) -> str:  # noqa: N802
        return self._name

    def GetType(self) -> _FakeSBType:  # noqa: N802
        return self._type

    def GetValueAsSigned(self, _default: int = 0) -> int:  # noqa: N802
        return self._signed

    def GetValueAsUnsigned(self, _default: int = 0) -> int:  # noqa: N802
        return self._unsigned

    def GetValue(self) -> str:  # noqa: N802
        return self._value_text

    def GetSummary(self) -> str:  # noqa: N802
        return ""

    def GetProcess(self) -> _FakeSBProcess | None:  # noqa: N802
        return self._process

    def GetChildMemberWithName(self, name: str) -> _FakeSBValue | None:  # noqa: N802
        return self._children.get(name)

    def CreateValueFromAddress(  # noqa: N802
        self,
        name: str,
        address: int,
        _sbtype: object,
    ) -> _FakeSBValue | None:
        template = self._address_values.get(address)
        if template is None:
            return None
        return _FakeSBValue(
            name,
            template._type,
            signed=template._signed,
            unsigned=template._unsigned,
            value_text=template._value_text,
            children=template._children,
            process=template._process,
            address_values=template._address_values,
        )


def test_register_cy_formatters_targets_real_stdlib_type_names() -> None:
    debugger = _FakeDebugger()
    register_cy_formatters(debugger, "fmt")
    assert debugger.commands == [
        "type summary add -w cy -F fmt.cy_str_summary str",
        'type summary add -w cy -x -F fmt.cy_list_summary "^list\\[.*\\]$"',
        'type synthetic add -w cy -x -l fmt.CyListSyntheticProvider "^list\\[.*\\]$"',
        'type summary add -w cy -x -F fmt.cy_dict_summary "^dict\\[.*\\]$"',
        'type synthetic add -w cy -x -l fmt.CyDictSyntheticProvider "^dict\\[.*\\]$"',
        'type summary add -w cy -x -F fmt.cy_set_summary "^set\\[.*\\]$"',
        'type synthetic add -w cy -x -l fmt.CySetSyntheticProvider "^set\\[.*\\]$"',
        'type summary add -w cy -x -F fmt.cy_tuple_summary "^cy_tuple\\[.*\\]$"',
        'type synthetic add -w cy -x -l fmt.CyTupleSyntheticProvider "^cy_tuple\\[.*\\]$"',
        'type summary add -w cy -x -F fmt.cy_variant_summary "^cy_variant\\[.*\\]$"',
        'type synthetic add -w cy -x -l fmt.CyVariantSyntheticProvider "^cy_variant\\[.*\\]$"',
        'type summary add -w cy -x -F fmt.cy_vref_summary "^cy_vref\\[.*\\]$"',
        "type category enable cy",
    ]


def test_stdlib_container_formatters_read_real_fields_and_pointee_stride(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(lldb_memory, "LLDB_MODULE", _FakeLldbModule())

    int64_t = _FakeSBType("int64", byte_size=8)
    uint8_t = _FakeSBType("uint8", byte_size=1)
    str_t = _FakeSBType("str", byte_size=16)
    ptr_u8_t = _FakeSBType("ptr[uint8]", pointee=uint8_t)
    ptr_i64_t = _FakeSBType("ptr[int64]", pointee=int64_t)
    ptr_str_t = _FakeSBType("ptr[str]", pointee=str_t)

    proc = _FakeSBProcess(
        {
            0x1000: b"alpha",
            0x2000: b"k1",
            0x3000: bytes([0, 1, 0, 1]),
        }
    )

    str_val = _FakeSBValue(
        "s",
        str_t,
        children={
            "data": _FakeSBValue("data", ptr_u8_t, unsigned=0x1000),
            "len": _FakeSBValue("len", int64_t, signed=5),
        },
        process=proc,
    )
    assert cy_str_summary(str_val, None) == "'alpha'"

    list_val = _FakeSBValue(
        "nums",
        _FakeSBType("list[int64]", byte_size=24),
        children={
            "__data": _FakeSBValue("__data", ptr_i64_t, unsigned=0x4000),
            "__len": _FakeSBValue("__len", int64_t, signed=2),
            "__cap": _FakeSBValue("__cap", int64_t, signed=4),
        },
        process=proc,
        address_values={
            0x4000: _FakeSBValue("", int64_t, signed=10, value_text="10"),
            0x4008: _FakeSBValue("", int64_t, signed=20, value_text="20"),
        },
    )
    assert cy_list_summary(list_val, None) == "[10, 20]"

    key_str = _FakeSBValue(
        "k",
        str_t,
        children={
            "data": _FakeSBValue("data", ptr_u8_t, unsigned=0x2000),
            "len": _FakeSBValue("len", int64_t, signed=2),
        },
        process=proc,
    )
    dict_val = _FakeSBValue(
        "scores",
        _FakeSBType("dict[str, int64]", byte_size=40),
        children={
            "__keys": _FakeSBValue("__keys", ptr_str_t, unsigned=0x5000),
            "__values": _FakeSBValue("__values", ptr_i64_t, unsigned=0x6000),
            "__states": _FakeSBValue("__states", ptr_u8_t, unsigned=0x3000),
            "__len": _FakeSBValue("__len", int64_t, signed=2),
            "__cap": _FakeSBValue("__cap", int64_t, signed=4),
        },
        process=proc,
        address_values={
            0x5010: key_str,
            0x5030: str_val,
            0x6008: _FakeSBValue("", int64_t, signed=99, value_text="99"),
            0x6018: _FakeSBValue("", int64_t, signed=42, value_text="42"),
        },
    )
    assert cy_dict_summary(dict_val, None) == "{'k1': 99, 'alpha': 42}"

    set_val = _FakeSBValue(
        "tags",
        _FakeSBType("set[int64]", byte_size=32),
        children={
            "__elems": _FakeSBValue("__elems", ptr_i64_t, unsigned=0x7000),
            "__states": _FakeSBValue("__states", ptr_u8_t, unsigned=0x3000),
            "__len": _FakeSBValue("__len", int64_t, signed=2),
            "__cap": _FakeSBValue("__cap", int64_t, signed=4),
        },
        process=proc,
        address_values={
            0x7008: _FakeSBValue("", int64_t, signed=7, value_text="7"),
            0x7018: _FakeSBValue("", int64_t, signed=11, value_text="11"),
        },
    )
    assert cy_set_summary(set_val, None) == "{7, 11}"
