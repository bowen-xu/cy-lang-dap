"""Cy 调试适配器（DAP）核心服务循环、自动构建编排与能力声明。"""

from __future__ import annotations

import os
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import BinaryIO, Final, cast

from cy_lang_dap.backend_session import LldbDapSessionBridge
from cy_lang_dap.compiler_driver import (
    CyDebugBuildError,
    build_cy_debug_target,
    discover_compiler_root,
    discover_lldb_dap,
)
from cy_lang_dap.transport import read_dap_message, write_dap_message

__all__: list[str] = [
    "ADAPTER_NAME",
    "ADAPTER_VERSION",
    "CyDebugAdapterServer",
    "default_cy_dap_capabilities",
]

ADAPTER_NAME: Final[str] = "cy-lang-dap"
ADAPTER_VERSION: Final[str] = "0.1.0"

_PASSTHROUGH_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "threads",
        "continue",
        "next",
        "stepIn",
        "stepOut",
        "pause",
    }
)


def default_cy_dap_capabilities() -> dict[str, object]:
    """返回对标 Python Debugger 体验的 Cy DAP 初始化能力声明。"""

    return {
        "supportsConfigurationDoneRequest": True,
        "supportsEvaluateForHovers": True,
        "supportsSetVariable": True,
        "supportsExceptionInfoRequest": True,
        "supportsTerminateRequest": True,
        "supportsConditionalBreakpoints": True,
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
    """管理单次 Cy DAP 调试会话的请求分派、自动 ``-g`` 构建与幕后引擎生命周期。"""

    compiler_root: Path | None
    lldb_dap_path: Path | None
    _next_seq: int
    _should_exit: bool
    _writer_lock: threading.Lock
    _active_writer: BinaryIO | None
    _bridge: LldbDapSessionBridge | None
    _client_init_args: dict[str, object]
    _pending_breakpoints: dict[str, dict[str, object]]
    _break_on_raised: bool
    _break_on_uncaught: bool
    _client_config_done: bool
    _backend_config_sent: bool
    _pending_reverse_requests: dict[int, int]

    def __init__(
        self,
        *,
        compiler_root: Path | None = None,
        lldb_dap_path: Path | None = None,
    ) -> None:
        self.compiler_root = compiler_root
        self.lldb_dap_path = lldb_dap_path
        self._next_seq = 1
        self._should_exit = False
        self._writer_lock = threading.Lock()
        self._active_writer = None
        self._bridge = None
        self._client_init_args = {}
        self._pending_breakpoints = {}
        self._break_on_raised = False
        self._break_on_uncaught = True
        self._client_config_done = False
        self._backend_config_sent = False
        self._pending_reverse_requests = {}

    def serve_streams(self, reader: BinaryIO, writer: BinaryIO) -> None:
        """在给定输入输出字节流上运行全双工 DAP 消息循环直至会话结束。"""

        self._active_writer = writer
        try:
            while not self._should_exit:
                message = read_dap_message(reader)
                if message is None:
                    break
                outgoing = self.handle_message(message)
                for item in outgoing:
                    self._send_to_client(item)
        finally:
            self._close_bridge()
            self._active_writer = None

    def handle_message(self, message: Mapping[str, object]) -> list[dict[str, object]]:
        """处理单条客户端 DAP 请求或反向响应，返回同步发回客户端的消息列表。"""

        msg_type = message.get("type")
        if msg_type == "response":
            raw_rseq = message.get("request_seq")
            if isinstance(raw_rseq, int) and self._bridge is not None:
                backend_seq = self._pending_reverse_requests.pop(raw_rseq, None)
                if backend_seq is not None:
                    self._bridge.forward_reverse_response(backend_seq, message)
            return []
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
        arguments: Mapping[str, object],
    ) -> list[dict[str, object]]:
        if command == "initialize":
            self._client_init_args = dict(arguments)
            response = self._make_response(
                request_seq=request_seq,
                command=command,
                body=default_cy_dap_capabilities(),
            )
            initialized_event = self._make_event("initialized")
            return [response, initialized_event]

        if command == "setBreakpoints":
            return [self._handle_set_breakpoints(request_seq, arguments)]

        if command == "setExceptionBreakpoints":
            return [self._handle_set_exception_breakpoints(request_seq, arguments)]

        if command == "launch":
            return self._handle_launch(request_seq, arguments)

        if command == "configurationDone":
            self._client_config_done = True
            if self._bridge is not None and not self._backend_config_sent:
                self._backend_config_sent = True
                _ = self._bridge.send_configuration_done()
            return [self._make_response(request_seq=request_seq, command=command)]

        if command == "disconnect":
            self._should_exit = True
            if self._bridge is not None:
                _ = self._bridge.call_backend("disconnect", arguments, timeout=3.0)
                self._close_bridge()
            return [self._make_response(request_seq=request_seq, command=command)]

        if command == "terminate":
            if self._bridge is not None:
                _ = self._bridge.call_backend("terminate", arguments, timeout=3.0)
            return [self._make_response(request_seq=request_seq, command=command)]

        if self._bridge is None:
            return [
                self._make_error_response(
                    request_seq=request_seq,
                    command=command,
                    error_message=f"unsupported DAP command in current state: {command}",
                )
            ]

        if command in _PASSTHROUGH_COMMANDS:
            res = self._bridge.call_backend(command, arguments)
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "stackTrace":
            res = self._bridge.purified_stack_trace(arguments)
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "scopes":
            res = self._bridge.purified_scopes(arguments)
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "variables":
            res = self._bridge.purified_variables(arguments)
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "setVariable":
            res = self._bridge.set_variable(arguments)
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "exceptionInfo":
            res = self._bridge.exception_info()
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "evaluate":
            res = self._bridge.evaluate_cy_expression(arguments)
            return [self._wrap_backend_result(request_seq, command, res)]

        return [
            self._make_error_response(
                request_seq=request_seq,
                command=command,
                error_message=f"unsupported DAP command: {command}",
            )
        ]

    def _handle_set_breakpoints(
        self,
        request_seq: int,
        arguments: Mapping[str, object],
    ) -> dict[str, object]:
        src = arguments.get("source")
        src_path = (
            str(cast(Mapping[str, object], src).get("path", ""))
            if isinstance(src, Mapping)
            else ""
        )
        norm_key = os.path.abspath(src_path) if src_path else "<unknown>"
        self._pending_breakpoints[norm_key] = dict(arguments)

        if self._bridge is not None:
            return self._wrap_backend_result(
                request_seq,
                "setBreakpoints",
                self._bridge.set_breakpoints(arguments),
            )

        raw_bps = arguments.get("breakpoints")
        tentative: list[dict[str, object]] = []
        if isinstance(raw_bps, list):
            for idx, bp in enumerate(raw_bps, start=1):
                if isinstance(bp, Mapping):
                    line = bp.get("line", 1)
                    tentative.append(
                        {
                            "id": idx,
                            "verified": True,
                            "line": line if isinstance(line, int) else 1,
                        }
                    )
        return self._make_response(
            request_seq=request_seq,
            command="setBreakpoints",
            body={"breakpoints": tentative},
        )

    def _handle_set_exception_breakpoints(
        self,
        request_seq: int,
        arguments: Mapping[str, object],
    ) -> dict[str, object]:
        raw_filters = arguments.get("filters")
        filters = (
            {str(item) for item in raw_filters}
            if isinstance(raw_filters, list)
            else set()
        )
        self._break_on_raised = "raised" in filters
        self._break_on_uncaught = "uncaught" in filters
        if self._bridge is not None:
            self._bridge.update_exception_filters(
                break_on_raised=self._break_on_raised,
                break_on_uncaught=self._break_on_uncaught,
            )
        return self._make_response(
            request_seq=request_seq,
            command="setExceptionBreakpoints",
            body={},
        )

    def _handle_launch(
        self,
        request_seq: int,
        arguments: Mapping[str, object],
    ) -> list[dict[str, object]]:
        program_raw = str(arguments.get("program", "")).strip()
        if not program_raw:
            return [
                self._make_error_response(
                    request_seq=request_seq,
                    command="launch",
                    error_message="launch 配置缺少必填字段 'program'（.cy 源文件路径）",
                )
            ]

        program_path = Path(program_raw).expanduser()
        raw_cwd = str(arguments.get("cwd", "")).strip()
        if not program_path.is_absolute() and raw_cwd:
            program_path = Path(raw_cwd) / program_path
        resolved_cwd = raw_cwd or str(program_path.resolve().parent)

        raw_cache_dir = arguments.get("buildCacheDir")
        cache_dir = (
            Path(str(raw_cache_dir)).expanduser()
            if isinstance(raw_cache_dir, str) and raw_cache_dir.strip()
            else None
        )
        raw_compiler_root = arguments.get("compilerRoot")
        explicit_root = (
            Path(str(raw_compiler_root)).expanduser()
            if isinstance(raw_compiler_root, str) and raw_compiler_root.strip()
            else self.compiler_root
        )
        raw_lldb_dap = arguments.get("lldbDapPath")
        explicit_lldb_dap = (
            Path(str(raw_lldb_dap)).expanduser()
            if isinstance(raw_lldb_dap, str) and raw_lldb_dap.strip()
            else self.lldb_dap_path
        )

        try:
            root = discover_compiler_root(explicit_root)
            lldb_dap = discover_lldb_dap(explicit_lldb_dap)
            artifact = build_cy_debug_target(
                program_path,
                compiler_root=root,
                cache_dir=cache_dir,
            )
        except CyDebugBuildError as err:
            err_msg = str(err)
            return [
                self._make_event(
                    "output",
                    {"category": "stderr", "output": f"Cy 调试构建失败:\n{err_msg}\n"},
                ),
                self._make_error_response(
                    request_seq=request_seq,
                    command="launch",
                    error_message=err_msg,
                ),
                self._make_event("terminated"),
            ]

        raw_prog_args = arguments.get("args")
        prog_args = (
            [str(a) for a in raw_prog_args]
            if isinstance(raw_prog_args, list)
            else []
        )
        raw_env = arguments.get("env")
        env_map = (
            {str(k): str(v) for k, v in raw_env.items()}
            if isinstance(raw_env, Mapping)
            else {}
        )
        stop_on_entry = bool(arguments.get("stopOnEntry", False))
        console = str(arguments.get("console", "integratedTerminal"))
        supports_terminal = bool(
            self._client_init_args.get("supportsRunInTerminalRequest", False)
        )
        run_in_terminal = console == "integratedTerminal" and supports_terminal

        formatter_path = (Path(__file__).resolve().parent / "lldb_formatters.py").resolve()
        bridge = LldbDapSessionBridge(
            lldb_dap_path=lldb_dap,
            manifest=artifact.manifest,
            emit_to_client=self._emit_async_from_bridge,
            send_reverse_request=self._emit_reverse_request_from_bridge,
        )
        self._bridge = bridge

        def _on_backend_launch(resp: dict[str, object]) -> None:
            wrapped = self._wrap_backend_result(request_seq, "launch", resp)
            self._send_to_client(wrapped)

        bridge.initialize_and_launch(
            client_init_args=self._client_init_args,
            executable_path=artifact.executable_path,
            formatter_script_path=formatter_path,
            program_args=prog_args,
            cwd=resolved_cwd,
            env=env_map,
            stop_on_entry=stop_on_entry,
            run_in_terminal=run_in_terminal,
            break_on_raised=self._break_on_raised,
            break_on_uncaught=self._break_on_uncaught,
            pending_breakpoints=self._pending_breakpoints,
            on_launch_response=_on_backend_launch,
        )
        if self._client_config_done and not self._backend_config_sent:
            self._backend_config_sent = True
            _ = bridge.send_configuration_done()
        return []

    def _emit_async_from_bridge(self, partial_event: Mapping[str, object]) -> None:
        event_name = str(partial_event.get("event", ""))
        raw_body = partial_event.get("body")
        body = (
            cast(Mapping[str, object], raw_body)
            if isinstance(raw_body, Mapping)
            else None
        )
        self._send_to_client(self._make_event(event_name, body))

    def _emit_reverse_request_from_bridge(
        self,
        command: str,
        arguments: Mapping[str, object],
        backend_request_seq: int,
    ) -> None:
        client_seq = self._allocate_seq()
        self._pending_reverse_requests[client_seq] = backend_request_seq
        self._send_to_client(
            {
                "seq": client_seq,
                "type": "request",
                "command": command,
                "arguments": dict(arguments),
            }
        )

    def _send_to_client(self, payload: Mapping[str, object]) -> None:
        writer = self._active_writer
        if writer is None:
            return
        with self._writer_lock:
            write_dap_message(writer, payload)

    def _close_bridge(self) -> None:
        if self._bridge is not None:
            self._bridge.close()
            self._bridge = None

    def _wrap_backend_result(
        self,
        request_seq: int,
        command: str,
        backend_resp: Mapping[str, object],
    ) -> dict[str, object]:
        raw_body = backend_resp.get("body")
        body = (
            cast(Mapping[str, object], raw_body)
            if isinstance(raw_body, Mapping)
            else None
        )
        if not bool(backend_resp.get("success", False)):
            detail = str(backend_resp.get("message") or "").strip()
            if not detail and body is not None:
                err_obj = body.get("error")
                if isinstance(err_obj, Mapping):
                    detail = str(
                        cast(Mapping[str, object], err_obj).get("format") or ""
                    ).strip()
            return self._make_error_response(
                request_seq=request_seq,
                command=command,
                error_message=detail or f"{command} failed",
            )
        return self._make_response(
            request_seq=request_seq,
            command=command,
            body=body,
        )

    def _allocate_seq(self) -> int:
        with self._writer_lock:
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
