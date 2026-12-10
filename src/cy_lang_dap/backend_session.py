"""管理幕后 ``lldb-dap`` 子进程的全双工消息桥接、会话同步与 Cy Watch 调度。"""

from __future__ import annotations

import queue
import subprocess
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, cast

from cy_lang_dap.dap_purifier import (
    extract_tagged_json,
    normalize_cy_display_value,
    purify_scopes_payload,
    purify_stack_frames_payload,
    purify_variables_payload,
)
from cy_lang_dap.manifest_loader import (
    LoadedDebugManifest,
    clean_dwarf_type_to_cy,
    is_hidden_runtime_symbol,
)
from cy_lang_dap.transport import DapProtocolError, read_dap_message, write_dap_message

__all__: list[str] = ["LldbDapSessionBridge"]


@dataclass(slots=True)
class _PendingBackendCall:
    """等待 ``lldb-dap`` 响应的同步调用槽。"""

    done: threading.Event
    response: dict[str, object] | None = None


class LldbDapSessionBridge:
    """封装幕后 ``lldb-dap`` 进程，对上层暴露纯粹的 Cy 语义化调试会话操作。"""

    _process: subprocess.Popen[bytes]
    _manifest: LoadedDebugManifest
    _emit_to_client: Callable[[Mapping[str, object]], None]
    _send_reverse_request: Callable[[str, Mapping[str, object], int], None]
    _write_lock: threading.Lock
    _state_lock: threading.Lock
    _next_backend_seq: int
    _pending_calls: dict[int, _PendingBackendCall]
    _async_handlers: dict[int, Callable[[dict[str, object]], None]]
    _event_queue: queue.Queue[dict[str, object] | None]
    _initialized_event: threading.Event
    _closed: bool
    _frame_raw_names: dict[int, str]
    _scope_meta: dict[int, tuple[int, bool]]
    _last_exception: dict[str, str]

    def __init__(
        self,
        *,
        lldb_dap_path: Path,
        manifest: LoadedDebugManifest,
        emit_to_client: Callable[[Mapping[str, object]], None],
        send_reverse_request: Callable[[str, Mapping[str, object], int], None],
    ) -> None:
        self._manifest = manifest
        self._emit_to_client = emit_to_client
        self._send_reverse_request = send_reverse_request
        self._write_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._next_backend_seq = 1
        self._pending_calls = {}
        self._async_handlers = {}
        self._event_queue = queue.Queue()
        self._initialized_event = threading.Event()
        self._closed = False
        self._frame_raw_names = {}
        self._scope_meta = {}
        self._last_exception = {
            "exceptionId": "Exception",
            "description": "",
        }

        self._process = subprocess.Popen(
            [str(lldb_dap_path), "--no-lldbinit", "--repl-mode", "command"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        reader_thread = threading.Thread(
            target=self._reader_loop,
            name="cy-dap-lldb-reader",
            daemon=True,
        )
        worker_thread = threading.Thread(
            target=self._event_worker_loop,
            name="cy-dap-event-worker",
            daemon=True,
        )
        reader_thread.start()
        worker_thread.start()

    def initialize_and_launch(
        self,
        *,
        client_init_args: Mapping[str, object],
        executable_path: Path,
        formatter_script_path: Path,
        program_args: list[str],
        cwd: str,
        env: Mapping[str, str],
        stop_on_entry: bool,
        run_in_terminal: bool,
        break_on_raised: bool,
        break_on_uncaught: bool,
        pending_breakpoints: Mapping[str, Mapping[str, object]],
        on_launch_response: Callable[[dict[str, object]], None],
    ) -> None:
        """驱动 ``lldb-dap`` 完成初始化、加载格式化器、重放断点并发起目标启动。"""

        init_args = dict(client_init_args)
        init_args["adapterID"] = "lldb-dap"
        init_resp = self.call_backend("initialize", init_args, timeout=15.0)
        if not bool(init_resp.get("success", False)):
            on_launch_response(init_resp)
            return

        launch_payload: dict[str, object] = {
            "program": str(executable_path),
            "args": program_args,
            "cwd": cwd,
            "stopOnEntry": stop_on_entry,
            "initCommands": [
                f"command script import '{formatter_script_path}'",
            ],
        }
        if env:
            launch_payload["env"] = [f"{k}={v}" for k, v in env.items()]
        if run_in_terminal:
            launch_payload["runInTerminal"] = True

        self.send_backend_async("launch", launch_payload, on_launch_response)

        if not self._initialized_event.wait(timeout=15.0):
            on_launch_response(
                {
                    "success": False,
                    "message": "幕后调试引擎 lldb-dap 初始化超时",
                }
            )
            return

        manifest_path_str = (
            str(self._manifest.manifest_path)
            if self._manifest.manifest_path is not None
            else ""
        )
        _ = self._run_repl_script(
            f"lldb_formatters.configure_session({manifest_path_str!r}, "
            f"{break_on_raised!r}, {break_on_uncaught!r})",
            frame_id=None,
        )
        for bp_args in pending_breakpoints.values():
            bp_resp = self.call_backend("setBreakpoints", bp_args)
            body = bp_resp.get("body")
            if isinstance(body, Mapping):
                raw_bps = body.get("breakpoints")
                if isinstance(raw_bps, list):
                    for bp in raw_bps:
                        if isinstance(bp, Mapping):
                            self._emit_to_client(
                                {
                                    "type": "event",
                                    "event": "breakpoint",
                                    "body": {"reason": "changed", "breakpoint": dict(bp)},
                                }
                            )

    def send_configuration_done(self) -> dict[str, object]:
        """向 ``lldb-dap`` 发送 ``configurationDone`` 以正式启动目标进程执行。"""

        return self.call_backend("configurationDone", {})

    def set_breakpoints(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """在活跃会话上同步更新源文件断点。"""

        return self.call_backend("setBreakpoints", arguments)

    def update_exception_filters(
        self,
        *,
        break_on_raised: bool,
        break_on_uncaught: bool,
    ) -> None:
        """在活跃会话上动态切换 ``Raised / Uncaught Exceptions`` 拦截状态。"""

        _ = self._run_repl_script(
            f"lldb_formatters.set_exception_filters({break_on_raised!r}, "
            f"{break_on_uncaught!r})",
            frame_id=None,
        )

    def purified_stack_trace(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """获取并净化调用栈：还原 Cy 可读函数名，过滤底层 C/C++/EH 运行时帧。"""

        query_args = dict(arguments)
        requested_start = int(cast(int, arguments.get("startFrame", 0) or 0))
        requested_levels = int(cast(int, arguments.get("levels", 20) or 20))
        query_args["startFrame"] = 0
        query_args["levels"] = max(64, requested_start + requested_levels + 16)

        resp = self.call_backend("stackTrace", query_args)
        if not bool(resp.get("success", False)):
            return resp
        raw_body = resp.get("body")
        if not isinstance(raw_body, Mapping):
            return resp
        raw_frames = raw_body.get("stackFrames")
        if not isinstance(raw_frames, list):
            return resp

        sliced, total, raw_names = purify_stack_frames_payload(
            raw_frames=raw_frames,
            manifest=self._manifest,
            requested_start=requested_start,
            requested_levels=requested_levels,
        )
        with self._state_lock:
            self._frame_raw_names.update(raw_names)
        return {
            "success": True,
            "body": {
                "stackFrames": sliced,
                "totalFrames": total,
            },
        }

    def purified_scopes(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """仅保留 ``Locals`` 与 ``Globals`` 两个纯净作用域，隐藏底层 CPU 寄存器面板。"""

        frame_id = int(cast(int, arguments.get("frameId", 0) or 0))
        resp = self.call_backend("scopes", arguments)
        if not bool(resp.get("success", False)):
            return resp
        raw_body = resp.get("body")
        if not isinstance(raw_body, Mapping):
            return resp
        raw_scopes = raw_body.get("scopes")
        if not isinstance(raw_scopes, list):
            return resp

        clean_scopes, scope_meta = purify_scopes_payload(
            raw_scopes=raw_scopes,
            frame_id=frame_id,
        )
        with self._state_lock:
            self._scope_meta.update(scope_meta)
        return {"success": True, "body": {"scopes": clean_scopes}}

    def purified_variables(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """过滤编译器合成槽，并将变量类型与布尔字面量统一转换为纯正 Cy 表示。"""

        var_ref = int(cast(int, arguments.get("variablesReference", 0) or 0))
        with self._state_lock:
            scope_info = self._scope_meta.get(var_ref)
            raw_frame_name = (
                self._frame_raw_names.get(scope_info[0])
                if scope_info is not None
                else None
            )
        is_top_scope = scope_info is not None
        is_global_scope = bool(scope_info[1]) if scope_info is not None else False

        resp = self.call_backend("variables", arguments)
        if not bool(resp.get("success", False)):
            return resp
        raw_body = resp.get("body")
        if not isinstance(raw_body, Mapping):
            return resp
        raw_vars = raw_body.get("variables")
        if not isinstance(raw_vars, list):
            return resp

        clean_vars = purify_variables_payload(
            raw_vars=raw_vars,
            manifest=self._manifest,
            raw_frame_name=raw_frame_name,
            is_top_scope=is_top_scope,
            is_global_scope=is_global_scope,
        )
        return {"success": True, "body": {"variables": clean_vars}}

    def set_variable(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """支持修改标量局部变量值并返回净化后的 Cy 值与类型。"""

        patched = dict(arguments)
        raw_val = str(patched.get("value", "")).strip()
        if raw_val == "True":
            patched["value"] = "true"
        elif raw_val == "False":
            patched["value"] = "false"

        resp = self.call_backend("setVariable", patched)
        if not bool(resp.get("success", False)):
            return resp
        raw_body = resp.get("body")
        if isinstance(raw_body, Mapping):
            body = dict(cast(Mapping[str, object], raw_body))
            cy_type = clean_dwarf_type_to_cy(str(body.get("type", "")))
            body["type"] = cy_type
            body["value"] = normalize_cy_display_value(str(body.get("value", "")), cy_type)
            return {"success": True, "body": body}
        return resp

    def exception_info(self) -> dict[str, object]:
        """返回最近一次触发断点的 Cy 异常类型与消息详情。"""

        out = self._run_repl_script(
            "print(lldb_formatters.inspect_exception_json())",
            frame_id=None,
        )
        parsed = extract_tagged_json(out, "__CY_EXC__:")
        if parsed is not None:
            exc_id = str(parsed.get("exceptionId", "Exception"))
            desc = str(parsed.get("description", ""))
            with self._state_lock:
                self._last_exception = {"exceptionId": exc_id, "description": desc}
        else:
            with self._state_lock:
                exc_id = self._last_exception["exceptionId"]
                desc = self._last_exception["description"]

        return {
            "success": True,
            "body": {
                "exceptionId": exc_id,
                "description": desc,
                "breakMode": "always",
                "details": {
                    "message": desc,
                    "typeName": exc_id,
                    "fullTypeName": exc_id,
                },
            },
        }

    def evaluate_cy_expression(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """在指定栈帧上安全求值 Cy Watch / Hover / Debug Console 表达式。"""

        expr = str(arguments.get("expression", "")).strip()
        raw_fid = arguments.get("frameId")
        frame_id = raw_fid if isinstance(raw_fid, int) else None
        out = self._run_repl_script(
            f"print(lldb_formatters.eval_watch_json({expr!r}))",
            frame_id=frame_id,
        )
        parsed = extract_tagged_json(out, "__CY_EVAL__:")
        if parsed is None:
            return {
                "success": False,
                "message": out.strip() or f"无法求值表达式: {expr}",
            }
        if not bool(parsed.get("ok", False)):
            return {
                "success": False,
                "message": str(parsed.get("error", f"无法求值表达式: {expr}")),
            }
        with self._state_lock:
            raw_frame_name = (
                self._frame_raw_names.get(frame_id) if frame_id is not None else None
            )
        raw_type = str(parsed.get("type", "unknown"))
        cy_type = self._manifest.resolve_variable_type(raw_frame_name, expr, raw_type)
        return {
            "success": True,
            "body": {
                "result": str(parsed.get("result", "")),
                "type": cy_type,
                "variablesReference": 0,
            },
        }

    def forward_reverse_response(
        self,
        backend_request_seq: int,
        client_response: Mapping[str, object],
    ) -> None:
        """将 VS Code 对 ``runInTerminal`` 等反向请求的响应回传给 ``lldb-dap``。"""

        payload: dict[str, object] = {
            "seq": self._allocate_backend_seq(),
            "type": "response",
            "request_seq": backend_request_seq,
            "command": str(client_response.get("command", "runInTerminal")),
            "success": bool(client_response.get("success", True)),
        }
        if "body" in client_response and isinstance(client_response["body"], Mapping):
            payload["body"] = dict(cast(Mapping[str, object], client_response["body"]))
        if "message" in client_response:
            payload["message"] = str(client_response["message"])
        self._write_backend(payload)

    def call_backend(
        self,
        command: str,
        arguments: Mapping[str, object] | None = None,
        *,
        timeout: float = 15.0,
    ) -> dict[str, object]:
        """向 ``lldb-dap`` 发送请求并同步等待其响应。"""

        slot = _PendingBackendCall(done=threading.Event())
        seq = self._allocate_backend_seq()
        with self._state_lock:
            if self._closed:
                return {"success": False, "message": "调试会话已关闭"}
            self._pending_calls[seq] = slot
        self._write_backend(
            {
                "seq": seq,
                "type": "request",
                "command": command,
                "arguments": dict(arguments or {}),
            }
        )
        if not slot.done.wait(timeout=timeout):
            with self._state_lock:
                _ = self._pending_calls.pop(seq, None)
            return {"success": False, "message": f"后端调试命令超时: {command}"}
        return slot.response or {"success": False, "message": f"后端无响应: {command}"}

    def send_backend_async(
        self,
        command: str,
        arguments: Mapping[str, object],
        on_response: Callable[[dict[str, object]], None],
    ) -> None:
        """向 ``lldb-dap`` 发送异步请求并在收到响应时触发回调。"""

        seq = self._allocate_backend_seq()
        with self._state_lock:
            self._async_handlers[seq] = on_response
        self._write_backend(
            {
                "seq": seq,
                "type": "request",
                "command": command,
                "arguments": dict(arguments),
            }
        )

    def close(self) -> None:
        """优雅终止幕后 ``lldb-dap`` 子进程并唤醒所有挂起调用。"""

        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            pending = list(self._pending_calls.values())
            self._pending_calls.clear()
        self._event_queue.put(None)
        for slot in pending:
            slot.response = {"success": False, "message": "会话已关闭"}
            slot.done.set()
        if self._process.poll() is None:
            try:
                self._process.terminate()
                _ = self._process.wait(timeout=2.0)
            except (OSError, subprocess.TimeoutExpired):
                self._process.kill()

    def _run_repl_script(self, python_stmt: str, *, frame_id: int | None) -> str:
        args: dict[str, object] = {
            "expression": f"script {python_stmt}",
            "context": "repl",
        }
        if frame_id is not None:
            args["frameId"] = frame_id
        resp = self.call_backend("evaluate", args, timeout=10.0)
        body = resp.get("body")
        if isinstance(body, Mapping):
            return str(body.get("result", ""))
        return str(resp.get("message", ""))

    def _allocate_backend_seq(self) -> int:
        with self._state_lock:
            seq = self._next_backend_seq
            self._next_backend_seq += 1
            return seq

    def _write_backend(self, message: Mapping[str, object]) -> None:
        stdin = self._process.stdin
        if stdin is None:
            return
        with self._write_lock:
            try:
                write_dap_message(cast(BinaryIO, stdin), message)
            except (BrokenPipeError, OSError):
                return

    def _reader_loop(self) -> None:
        stdout = self._process.stdout
        if stdout is None:
            return
        stream = cast(BinaryIO, stdout)
        async_callbacks: list[tuple[Callable[[dict[str, object]], None], dict[str, object]]] = []
        while True:
            try:
                msg = read_dap_message(stream)
            except (DapProtocolError, OSError):
                break
            if msg is None:
                break

            mtype = msg.get("type")
            if mtype == "response":
                req_seq = msg.get("request_seq")
                if isinstance(req_seq, int):
                    async_cb: Callable[[dict[str, object]], None] | None = None
                    with self._state_lock:
                        slot = self._pending_calls.pop(req_seq, None)
                        if slot is None:
                            async_cb = self._async_handlers.pop(req_seq, None)
                    if slot is not None:
                        slot.response = msg
                        slot.done.set()
                    elif async_cb is not None:
                        async_callbacks.append((async_cb, msg))
                while async_callbacks:
                    cb, payload = async_callbacks.pop(0)
                    cb(payload)
            elif mtype == "event":
                if msg.get("event") == "initialized":
                    self._initialized_event.set()
                    continue
                self._event_queue.put(msg)
            elif mtype == "request":
                self._event_queue.put(msg)

        self._event_queue.put(None)

    def _event_worker_loop(self) -> None:
        while True:
            msg = self._event_queue.get()
            if msg is None:
                break
            if msg.get("type") == "request":
                self._handle_backend_reverse_request(msg)
                continue
            event_name = str(msg.get("event", ""))
            raw_body = msg.get("body")
            body = (
                dict(cast(Mapping[str, object], raw_body))
                if isinstance(raw_body, Mapping)
                else {}
            )
            if event_name == "output":
                text = str(body.get("output", ""))
                if "To get started with the debug console try" in text:
                    continue
                self._emit_to_client({"type": "event", "event": "output", "body": body})
            elif event_name == "stopped":
                self._handle_stopped_event(body)
            else:
                self._emit_to_client({"type": "event", "event": event_name, "body": body})

    def _handle_backend_reverse_request(self, msg: Mapping[str, object]) -> None:
        command = str(msg.get("command", ""))
        backend_seq = int(cast(int, msg.get("seq", 0) or 0))
        raw_args = msg.get("arguments")
        args = (
            dict(cast(Mapping[str, object], raw_args))
            if isinstance(raw_args, Mapping)
            else {}
        )
        if command == "runInTerminal" and not args.get("title"):
            args["title"] = "Cy Debug"
        self._send_reverse_request(command, args, backend_seq)

    def _handle_stopped_event(self, body: dict[str, object]) -> None:
        tid = body.get("threadId")
        if isinstance(tid, int):
            top_raw = self._peek_top_raw_frame_name(tid)
            if top_raw and is_hidden_runtime_symbol(top_raw) and any(
                token in top_raw
                for token in ("cy_throw", "cy_terminate", "terminate", "abort", "cxa")
            ):
                exc_resp = self.exception_info()
                exc_body = cast(Mapping[str, object], exc_resp.get("body") or {})
                exc_id = str(exc_body.get("exceptionId", "Exception"))
                exc_desc = str(exc_body.get("description", ""))
                body["reason"] = "exception"
                body["description"] = f"Exception has occurred: {exc_id}"
                body["text"] = f"{exc_id}: {exc_desc}" if exc_desc else exc_id
                body.pop("hitBreakpointIds", None)
        self._emit_to_client({"type": "event", "event": "stopped", "body": body})

    def _peek_top_raw_frame_name(self, thread_id: int) -> str:
        resp = self.call_backend(
            "stackTrace",
            {"threadId": thread_id, "startFrame": 0, "levels": 1},
            timeout=5.0,
        )
        raw_body = resp.get("body")
        if isinstance(raw_body, Mapping):
            frames = raw_body.get("stackFrames")
            if isinstance(frames, list) and frames and isinstance(frames[0], Mapping):
                return str(cast(Mapping[str, object], frames[0]).get("name", ""))
        return ""
