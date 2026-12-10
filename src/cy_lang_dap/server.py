"""Cy 调试适配器（DAP）核心服务循环与基础能力声明。"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import BinaryIO, Final, cast

from cy_lang_dap.transport import read_dap_message, write_dap_message

__all__: list[str] = [
    "ADAPTER_NAME",
    "ADAPTER_VERSION",
    "CyDebugAdapterServer",
    "default_cy_dap_capabilities",
]

ADAPTER_NAME: Final[str] = "cy-lang-dap"
ADAPTER_VERSION: Final[str] = "0.1.0"


def default_cy_dap_capabilities() -> dict[str, object]:
    """返回对标 Python Debugger 体验的 Cy DAP 初始化能力声明。

    Returns:
        供 DAP ``initialize`` 响应使用的能力字典。
    """
    return {
        "supportsConfigurationDoneRequest": True,
        "supportsEvaluateForHovers": True,
        "supportsSetVariable": True,
        "supportsExceptionInfoRequest": True,
        "supportsTerminateRequest": True,
        "exceptionBreakpointFilters": [
            {
                "filter": "raised",
                "label": "Raised Exceptions",
                "description": "Break whenever a Cy exception is raised.",
                "default": False,
            },
            {
                "filter": "uncaught",
                "label": "Uncaught Exceptions",
                "description": "Break when an uncaught Cy exception terminates execution.",
                "default": True,
            },
        ],
    }


class CyDebugAdapterServer:
    """管理单次 Cy DAP 调试会话的请求分派与序列号生命周期。"""

    compiler_root: Path | None
    lldb_dap_path: Path | None
    _next_seq: int
    _should_exit: bool

    def __init__(
        self,
        *,
        compiler_root: Path | None = None,
        lldb_dap_path: Path | None = None,
    ) -> None:
        """初始化调试适配器服务实例。

        Args:
            compiler_root: 可选的 Cy 编译器仓库根目录路径。
            lldb_dap_path: 可选的幕后 ``lldb-dap`` 可执行文件路径。
        """
        self.compiler_root = compiler_root
        self.lldb_dap_path = lldb_dap_path
        self._next_seq = 1
        self._should_exit = False

    def serve_streams(self, reader: BinaryIO, writer: BinaryIO) -> None:
        """在给定输入输出字节流上运行同步 DAP 消息循环直至会话结束。

        Args:
            reader: 接收客户端 DAP 帧的输入流。
            writer: 向客户端发送 DAP 响应与事件的输出流。
        """
        while not self._should_exit:
            message = read_dap_message(reader)
            if message is None:
                break
            outgoing = self.handle_message(message)
            for item in outgoing:
                write_dap_message(writer, item)

    def handle_message(self, message: Mapping[str, object]) -> list[dict[str, object]]:
        """处理单条客户端 DAP 消息并返回需发回客户端的响应与事件序列。

        Args:
            message: 解码后的客户端消息字典。

        Returns:
            按发送顺序排列的响应与事件字典列表。
        """
        msg_type = message.get("type")
        if msg_type != "request":
            return []
        raw_seq = message.get("seq", 0)
        request_seq = raw_seq if isinstance(raw_seq, int) else 0
        command = str(message.get("command", ""))
        raw_args = message.get("arguments")
        arguments = (
            cast(Mapping[str, object], raw_args) if isinstance(raw_args, Mapping) else {}
        )
        return self._dispatch_request(request_seq, command, arguments)

    def _dispatch_request(
        self,
        request_seq: int,
        command: str,
        _arguments: Mapping[str, object],
    ) -> list[dict[str, object]]:
        if command == "initialize":
            response = self._make_response(
                request_seq=request_seq,
                command=command,
                body=default_cy_dap_capabilities(),
            )
            initialized_event = self._make_event("initialized")
            return [response, initialized_event]
        if command == "configurationDone":
            return [self._make_response(request_seq=request_seq, command=command)]
        if command == "disconnect":
            self._should_exit = True
            return [self._make_response(request_seq=request_seq, command=command)]
        if command == "terminate":
            return [self._make_response(request_seq=request_seq, command=command)]
        return [
            self._make_error_response(
                request_seq=request_seq,
                command=command,
                error_message=f"unsupported DAP command in current state: {command}",
            )
        ]

    def _allocate_seq(self) -> int:
        seq = self._next_seq
        self._next_seq += 1
        return seq

    def _make_response(
        self,
        *,
        request_seq: int,
        command: str,
        body: Mapping[str, object] | None = None,
    ) -> dict[str, object]:
        payload: dict[str, object] = {
            "seq": self._allocate_seq(),
            "type": "response",
            "request_seq": request_seq,
            "success": True,
            "command": command,
        }
        if body is not None:
            payload["body"] = dict(body)
        return payload

    def _make_error_response(
        self,
        *,
        request_seq: int,
        command: str,
        error_message: str,
    ) -> dict[str, object]:
        return {
            "seq": self._allocate_seq(),
            "type": "response",
            "request_seq": request_seq,
            "success": False,
            "command": command,
            "message": error_message,
        }

    def _make_event(
        self,
        event: str,
        body: Mapping[str, object] | None = None,
    ) -> dict[str, object]:
        payload: dict[str, object] = {
            "seq": self._allocate_seq(),
            "type": "event",
            "event": event,
        }
        if body is not None:
            payload["body"] = dict(body)
        return payload
