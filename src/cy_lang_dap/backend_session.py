"""Full-duplex message bridge, session sync, and Cy Watch dispatch for ``lldb-dap``."""

from __future__ import annotations

import json
import os
import queue
import signal
import subprocess
import sys
import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, cast

from cy_lang_dap.dap_purifier import (
    build_debug_console_completions,
    extract_tagged_json,
    is_noisy_lldb_console_output,
    normalize_cy_display_value,
    purify_scopes_payload,
    purify_stack_frames_payload,
    purify_variables_payload,
    translate_cy_breakpoint_arguments,
)
from cy_lang_dap.launcher import launch_spec_path_for_token
from cy_lang_dap.manifest_loader import (
    LoadedDebugManifest,
    clean_dwarf_type_to_cy,
    is_hidden_runtime_symbol,
)
from cy_lang_dap.transport import DapProtocolError, read_dap_message, write_dap_message

__all__: list[str] = ["LldbDapSessionBridge"]


@dataclass(slots=True)
class _PendingBackendCall:
    """Synchronous call slot awaiting a response from ``lldb-dap``."""

    done: threading.Event
    response: dict[str, object] | None = None


class LldbDapSessionBridge:
    """Wrap the backend ``lldb-dap`` process and expose Cy-level debug session operations."""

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
    _source_program_path: str
    _launch_cwd: str
    _launch_env: dict[str, str]
    _program_args: list[str]
    _pause_pending: bool
    _target_pid: int | None
    _backend_to_client_bp_id: dict[int, int]
    _terminated_emitted: bool
    _launch_spec_files: list[Path]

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
        self._source_program_path = ""
        self._launch_cwd = ""
        self._launch_env = {}
        self._program_args = []
        self._pause_pending = False
        self._target_pid = None
        self._backend_to_client_bp_id = {}
        self._terminated_emitted = False
        self._launch_spec_files = []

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
        source_program_path: Path,
        formatter_script_path: Path,
        program_args: list[str],
        cwd: str,
        env: Mapping[str, str],
        stop_on_entry: bool,
        run_in_terminal: bool,
        break_on_raised: bool,
        break_on_uncaught: bool,
        on_launch_response: Callable[[dict[str, object]], None],
    ) -> bool:
        """Drive ``lldb-dap`` through initialization, target launch, and formatter registration."""

        self._source_program_path = str(source_program_path.resolve())
        self._launch_cwd = cwd
        self._launch_env = dict(env)
        self._program_args = list(program_args)

        init_args = dict(client_init_args)
        init_args["adapterID"] = "lldb-dap"
        init_resp = self.call_backend("initialize", init_args, timeout=15.0)
        if not bool(init_resp.get("success", False)):
            on_launch_response(init_resp)
            return False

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
            return False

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
        return True

    def replay_breakpoints(
        self,
        arguments: Mapping[str, object],
        tentative_ids: list[int],
    ) -> None:
        """Replay cached breakpoints to ``lldb-dap``, map IDs, and emit update events."""

        patched = translate_cy_breakpoint_arguments(arguments)
        bp_resp = self.call_backend("setBreakpoints", patched)
        body = bp_resp.get("body")
        if not isinstance(body, Mapping):
            return
        raw_bps = body.get("breakpoints")
        if not isinstance(raw_bps, list):
            return
        for idx, bp in enumerate(raw_bps):
            if isinstance(bp, Mapping):
                bp_payload = dict(cast(Mapping[str, object], bp))
                backend_id = bp_payload.get("id")
                if idx < len(tentative_ids):
                    client_id = tentative_ids[idx]
                    if isinstance(backend_id, int):
                        with self._state_lock:
                            self._backend_to_client_bp_id[backend_id] = client_id
                    bp_payload["id"] = client_id
                self._emit_to_client(
                    {
                        "type": "event",
                        "event": "breakpoint",
                        "body": {"reason": "changed", "breakpoint": bp_payload},
                    }
                )

    def send_configuration_done(self) -> dict[str, object]:
        """Send ``configurationDone`` synchronously to ``lldb-dap``."""

        return self.call_backend("configurationDone", {})

    def send_configuration_done_async(
        self,
        on_response: Callable[[dict[str, object]], None],
    ) -> None:
        """Send ``configurationDone`` asynchronously to avoid blocking the outer read loop."""

        self.send_backend_async("configurationDone", {}, on_response)

    def set_breakpoints(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """Update source breakpoints on the active session (translating Cy conditions)."""

        return self.call_backend(
            "setBreakpoints",
            translate_cy_breakpoint_arguments(arguments),
        )

    def request_pause(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """Record a user-initiated Pause and forward the pause request to ``lldb-dap``."""

        with self._state_lock:
            self._pause_pending = True
        resp = self.call_backend("pause", arguments)
        if not bool(resp.get("success", False)):
            with self._state_lock:
                self._pause_pending = False
        return resp

    def clear_pause_pending(self) -> None:
        """Clear any pending pause marker before resuming (``continue`` / stepping)."""

        with self._state_lock:
            self._pause_pending = False

    def completions(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """Return variable completion candidates for Debug Console input."""

        text = str(arguments.get("text", ""))
        targets = build_debug_console_completions(
            manifest=self._manifest,
            prefix_text=text,
        )
        return {"success": True, "body": {"targets": targets}}

    def disconnect_and_terminate(
        self,
        arguments: Mapping[str, object],
        *,
        emit_terminated_event: bool = False,
    ) -> dict[str, object]:
        """Disconnect debugging and ensure any paused or terminal-hosted target is terminated."""

        disc_args = dict(arguments)
        if disc_args.get("terminateDebuggee") is not False:
            disc_args["terminateDebuggee"] = True
        resp = self.call_backend("disconnect", disc_args, timeout=2.5)
        self._force_kill_target_process()
        if emit_terminated_event:
            self._emit_terminated_once()
        return resp if bool(resp.get("success", False)) else {"success": True, "body": {}}

    def _force_kill_target_process(self) -> None:
        with self._state_lock:
            pid = self._target_pid
            self._target_pid = None
        if isinstance(pid, int) and pid > 1 and pid != os.getpid():
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    def _emit_terminated_once(self) -> None:
        with self._state_lock:
            if self._terminated_emitted:
                return
            self._terminated_emitted = True
        self._emit_to_client({"type": "event", "event": "terminated", "body": {}})

    def update_exception_filters(
        self,
        *,
        break_on_raised: bool,
        break_on_uncaught: bool,
    ) -> None:
        """Toggle ``Raised / Uncaught Exceptions`` interception on the active session."""

        _ = self._run_repl_script(
            f"lldb_formatters.set_exception_filters({break_on_raised!r}, "
            f"{break_on_uncaught!r})",
            frame_id=None,
        )

    def purified_stack_trace(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """Fetch and purify the call stack: restore Cy names and hide C/C++/EH runtime frames."""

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
        """Keep only ``Locals`` and ``Globals`` scopes, hiding the CPU registers panel."""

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
        """Filter compiler temporaries and normalize types and booleans to Cy formatting."""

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
        """Modify a scalar local variable and return its purified Cy value and type."""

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
        """Return the Cy exception type and message details from the latest exception stop."""

        out = self._run_repl_script(
            "print(lldb_formatters.inspect_exception_json())",
            frame_id=None,
        )
        parsed = extract_tagged_json(out, "__CY_EXC__:")
        if parsed is not None and bool(parsed.get("found", True)):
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
        """Safely evaluate a Cy Watch / Hover / Debug Console expression on a given frame."""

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
        """Forward VS Code's reverse-request response (e.g. ``runInTerminal``) to ``lldb-dap``."""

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
        """Send a request to ``lldb-dap`` and block until its response arrives."""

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
        """Send an asynchronous request to ``lldb-dap`` and invoke a callback on reply."""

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
        """Gracefully terminate the backend ``lldb-dap`` process and wake pending callers."""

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
        self._force_kill_target_process()
        if self._process.poll() is None:
            try:
                self._process.terminate()
                _ = self._process.wait(timeout=1.5)
            except (OSError, subprocess.TimeoutExpired):
                self._process.kill()
        for spec_file in self._launch_spec_files:
            try:
                spec_file.unlink(missing_ok=True)
            except OSError:
                pass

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
            if event_name in ("capabilities", "module"):
                # Never leak lldb-dap internal capabilities (e.g. supportsRestartRequest / C++
                # exception filters) or hundreds of system dylib module events to the frontend.
                continue
            if event_name == "output":
                category = str(body.get("category", "console"))
                text = str(body.get("output", ""))
                if is_noisy_lldb_console_output(category, text):
                    continue
                self._emit_to_client({"type": "event", "event": "output", "body": body})
            elif event_name == "process":
                raw_pid = body.get("systemProcessId")
                if isinstance(raw_pid, int) and raw_pid > 0:
                    with self._state_lock:
                        self._target_pid = raw_pid
                if self._source_program_path:
                    body["name"] = Path(self._source_program_path).name
                body["startMethod"] = "launch"
                self._emit_to_client({"type": "event", "event": "process", "body": body})
            elif event_name == "breakpoint":
                raw_bp = body.get("breakpoint")
                if isinstance(raw_bp, Mapping):
                    bp_copy = dict(cast(Mapping[str, object], raw_bp))
                    bid = bp_copy.get("id")
                    if isinstance(bid, int):
                        with self._state_lock:
                            bp_copy["id"] = self._backend_to_client_bp_id.get(bid, bid)
                    body["breakpoint"] = bp_copy
                self._emit_to_client({"type": "event", "event": "breakpoint", "body": body})
            elif event_name == "terminated":
                self._emit_terminated_once()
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
        if command == "runInTerminal":
            args["kind"] = "integrated"
            args["title"] = "Cy Debug Console"
            if self._launch_cwd:
                args["cwd"] = self._launch_cwd
            merged_env: dict[str, str] = {}
            raw_backend_env = args.get("env")
            if isinstance(raw_backend_env, Mapping):
                for key, val in cast(Mapping[object, object], raw_backend_env).items():
                    key_str = str(key)
                    if val is not None and key_str != "TERM":
                        merged_env[key_str] = str(val)
            merged_env.update(self._launch_env)
            raw_cmd = args.get("args")
            if isinstance(raw_cmd, list) and raw_cmd and self._source_program_path:
                cmd_list = [str(item) for item in raw_cmd]
                token = f"{os.getpid()}-{uuid.uuid4().hex[:6]}"
                spec_file = launch_spec_path_for_token(token)
                try:
                    fd = os.open(
                        str(spec_file),
                        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                        0o600,
                    )
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        json.dump({"cmd": cmd_list, "env": merged_env}, fh)
                    self._launch_spec_files.append(spec_file)
                    launcher_py = Path(__file__).resolve().parent / "launcher.py"
                    args["args"] = [
                        sys.executable,
                        str(launcher_py),
                        token,
                        "--",
                        self._source_program_path,
                        *self._program_args,
                    ]
                    # Match debugpy/adapter/launchers.py: pass env via the launch descriptor file
                    # and send `{}` in VS Code's runInTerminal so VS Code renders a clean
                    # `/usr/bin/env <python> .../launcher.py <token> -- <file.cy>` command line.
                    args["env"] = {}
                except OSError:
                    args["env"] = merged_env
            else:
                args["env"] = merged_env
        self._send_reverse_request(command, args, backend_seq)

    def _handle_stopped_event(self, body: dict[str, object]) -> None:
        raw_hits = body.get("hitBreakpointIds")
        if isinstance(raw_hits, list):
            with self._state_lock:
                body["hitBreakpointIds"] = [
                    self._backend_to_client_bp_id.get(hid, hid)
                    if isinstance(hid, int)
                    else hid
                    for hid in raw_hits
                ]

        desc = str(body.get("description", ""))
        txt = str(body.get("text", ""))
        with self._state_lock:
            was_pause = self._pause_pending
            self._pause_pending = False

        if (
            was_pause
            or body.get("reason") == "pause"
            or "SIGSTOP" in desc
            or "SIGSTOP" in txt
            or "SIGINT" in desc
            or "SIGINT" in txt
        ):
            body["reason"] = "pause"
            body["description"] = "Paused"
            body.pop("text", None)
            body.pop("hitBreakpointIds", None)
            self._emit_to_client({"type": "event", "event": "stopped", "body": body})
            return

        tid = body.get("threadId")
        is_cy_eh_stop = False
        if isinstance(tid, int):
            top_raw = self._peek_top_raw_frame_name(tid)
            if top_raw and is_hidden_runtime_symbol(top_raw) and any(
                token in top_raw
                for token in ("cy_throw", "cy_terminate", "terminate", "abort", "cxa")
            ):
                is_cy_eh_stop = True
                exc_resp = self.exception_info()
                exc_body = cast(Mapping[str, object], exc_resp.get("body") or {})
                exc_id = str(exc_body.get("exceptionId", "Exception"))
                exc_desc = str(exc_body.get("description", ""))
                body["reason"] = "exception"
                body["description"] = f"Exception has occurred: {exc_id}"
                body["text"] = f"{exc_id}: {exc_desc}" if exc_desc else exc_id
                body.pop("hitBreakpointIds", None)

        if not is_cy_eh_stop and body.get("reason") == "exception":
            sig_detail = txt or desc or "Runtime signal"
            with self._state_lock:
                self._last_exception = {
                    "exceptionId": "RuntimeSignal",
                    "description": sig_detail,
                }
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
