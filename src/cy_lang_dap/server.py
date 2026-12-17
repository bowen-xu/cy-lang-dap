"""Core Cy Debug Adapter (DAP) service loop, auto-build orchestration, and capabilities."""

from __future__ import annotations

import os
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Final, cast

from cy_lang_dap.backend_session import LldbDapSessionBridge
from cy_lang_dap.build_progress import (
    BUILD_PROGRESS_ID,
    BuildProgressTracker,
    PartialEvent,
    build_failure_events,
    summarize_build_failure,
)
from cy_lang_dap.compiler_driver import (
    BuildCancellation,
    CyDebugBuildCancelled,
    CyDebugBuildError,
    DebugBuildArtifact,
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

# Upper bound on how long session teardown waits for a cancelled build to unwind.
_LAUNCH_JOIN_TIMEOUT: Final[float] = 2.0

_LAUNCH_CANCELLED_MESSAGE: Final[str] = "已取消 Cy 调试构建"

_PASSTHROUGH_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "threads",
        "continue",
        "next",
        "stepIn",
        "stepOut",
        "pause",
        "source",
    }
)


def default_cy_dap_capabilities() -> dict[str, object]:
    """Return Cy DAP initialize capabilities modeled after the Python Debugger experience."""

    return {
        "supportsConfigurationDoneRequest": True,
        "supportsEvaluateForHovers": True,
        "supportsSetVariable": True,
        "supportsExceptionInfoRequest": True,
        "supportsCancelRequest": True,
        "supportsTerminateRequest": False,
        "supportsRestartRequest": False,
        "supportsConditionalBreakpoints": True,
        "supportsHitConditionalBreakpoints": True,
        "supportsLogPoints": True,
        "supportsCompletionsRequest": True,
        "supportsLoadedSourcesRequest": True,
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


@dataclass(frozen=True, slots=True)
class _LaunchRequest:
    """Bundle everything the launch thread needs after ``_handle_launch`` has returned."""

    request_seq: int
    arguments: Mapping[str, object]
    program_path: Path
    resolved_cwd: str
    cache_dir: Path | None
    compiler_root: Path | None
    lldb_dap_path: Path | None
    tracker: BuildProgressTracker
    cancellation: BuildCancellation


class CyDebugAdapterServer:
    """Manage request dispatch, ``-g`` auto-build, and backend lifecycle for a Cy DAP session."""

    compiler_root: Path | None
    lldb_dap_path: Path | None
    _next_seq: int
    _next_bp_id: int
    _should_exit: bool
    _writer_lock: threading.RLock
    _state_lock: threading.Lock
    _active_writer: BinaryIO | None
    _bridge: LldbDapSessionBridge | None
    _client_init_args: dict[str, object]
    _pending_breakpoints: dict[str, dict[str, object]]
    _pending_bp_ids: dict[str, list[int]]
    _bp_generation: int
    _break_on_raised: bool
    _break_on_uncaught: bool
    _client_config_done: bool
    _backend_ready: bool
    _backend_config_sent: bool
    _pending_config_done_seqs: list[int]
    _pending_reverse_requests: dict[int, int]
    _launched_source_path: str
    _launch_cancellation: BuildCancellation | None
    _pending_launch_seq: int | None
    _launch_thread: threading.Thread | None

    def __init__(
        self,
        *,
        compiler_root: Path | None = None,
        lldb_dap_path: Path | None = None,
    ) -> None:
        self.compiler_root = compiler_root
        self.lldb_dap_path = lldb_dap_path
        self._next_seq = 1
        self._next_bp_id = 1
        self._should_exit = False
        # Reentrant, so a message can be built and sent under one lock hold (``_emit_locked``).
        self._writer_lock = threading.RLock()
        self._state_lock = threading.Lock()
        self._active_writer = None
        self._bridge = None
        self._client_init_args = {}
        self._pending_breakpoints = {}
        self._pending_bp_ids = {}
        self._bp_generation = 0
        self._break_on_raised = False
        self._break_on_uncaught = True
        self._client_config_done = False
        self._backend_ready = False
        self._backend_config_sent = False
        self._pending_config_done_seqs = []
        self._pending_reverse_requests = {}
        self._launched_source_path = ""
        self._launch_cancellation = None
        self._pending_launch_seq = None
        self._launch_thread = None

    def serve_streams(self, reader: BinaryIO, writer: BinaryIO) -> None:
        """Run the full-duplex DAP message loop on the given byte streams until session exit."""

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
            # A build may still be running on the launch thread; stop it before the streams
            # close so no orphaned compiler outlives this session.
            self._cancel_launch_build()
            self._join_launch_thread()
            self._close_bridge()
            self._active_writer = None

    def handle_message(self, message: Mapping[str, object]) -> list[dict[str, object]]:
        """Handle one client DAP request or reverse response and return synchronous replies."""

        msg_type = message.get("type")
        if msg_type == "response":
            raw_rseq = message.get("request_seq")
            if isinstance(raw_rseq, int):
                with self._state_lock:
                    backend_seq = self._pending_reverse_requests.pop(raw_rseq, None)
                    bridge = self._bridge
                if backend_seq is not None and bridge is not None:
                    bridge.forward_reverse_response(backend_seq, message)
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

        if command in (
            "setFunctionBreakpoints",
            "setInstructionBreakpoints",
            "setDataBreakpoints",
            "breakpointLocations",
        ):
            return [
                self._make_response(
                    request_seq=request_seq,
                    command=command,
                    body={"breakpoints": []},
                )
            ]

        if command == "setExceptionBreakpoints":
            return [self._handle_set_exception_breakpoints(request_seq, arguments)]

        if command == "loadedSources":
            sources = (
                [
                    {
                        "name": Path(self._launched_source_path).name,
                        "path": self._launched_source_path,
                    }
                ]
                if self._launched_source_path
                else []
            )
            return [
                self._make_response(
                    request_seq=request_seq,
                    command=command,
                    body={"sources": sources},
                )
            ]

        if command == "modules":
            return [
                self._make_response(
                    request_seq=request_seq,
                    command=command,
                    body={"modules": [], "totalModules": 0},
                )
            ]

        if command == "launch":
            return self._handle_launch(request_seq, arguments)

        if command == "configurationDone":
            return self._handle_configuration_done(request_seq)

        if command == "cancel":
            return [self._handle_cancel(request_seq, arguments)]

        if command == "disconnect":
            self._should_exit = True
            self._cancel_launch_build()
            with self._state_lock:
                bridge = self._bridge
            if bridge is not None:
                _ = bridge.disconnect_and_terminate(
                    arguments,
                    emit_terminated_event=False,
                )
                self._close_bridge()
            return [self._make_response(request_seq=request_seq, command=command)]

        if command == "terminate":
            build_pending = self._cancel_launch_build()
            with self._state_lock:
                bridge = self._bridge
            if bridge is not None:
                _ = bridge.disconnect_and_terminate(
                    {"terminateDebuggee": True},
                    emit_terminated_event=True,
                )
                self._close_bridge()
            elif not build_pending:
                # A pending build ends the session itself once the compiler has stopped.
                self._send_to_client(self._make_event("terminated", {}))
            return [self._make_response(request_seq=request_seq, command=command)]

        with self._state_lock:
            bridge = self._bridge
            ready = self._backend_ready

        if bridge is None or not ready:
            if command == "threads":
                return [
                    self._make_response(
                        request_seq=request_seq,
                        command=command,
                        body={"threads": []},
                    )
                ]
            if command == "completions":
                return [
                    self._make_response(
                        request_seq=request_seq,
                        command=command,
                        body={"targets": []},
                    )
                ]
            return [
                self._make_error_response(
                    request_seq=request_seq,
                    command=command,
                    error_message=f"调试会话尚未就绪或已结束: {command}",
                )
            ]

        if command == "pause":
            res = bridge.request_pause(arguments)
            return [self._wrap_backend_result(request_seq, command, res)]
        if command in _PASSTHROUGH_COMMANDS:
            if command in ("continue", "next", "stepIn", "stepOut"):
                bridge.clear_pause_pending()
            res = bridge.call_backend(command, arguments)
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "completions":
            res = bridge.completions(arguments)
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "stackTrace":
            res = bridge.purified_stack_trace(arguments)
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "scopes":
            res = bridge.purified_scopes(arguments)
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "variables":
            res = bridge.purified_variables(arguments)
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "setVariable":
            res = bridge.set_variable(arguments)
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "exceptionInfo":
            res = bridge.exception_info()
            return [self._wrap_backend_result(request_seq, command, res)]
        if command == "evaluate":
            res = bridge.evaluate_cy_expression(arguments)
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

        with self._state_lock:
            ready = self._backend_ready
            bridge = self._bridge
            if not ready or bridge is None:
                self._pending_breakpoints[norm_key] = dict(arguments)
                self._bp_generation += 1
                raw_bps = arguments.get("breakpoints")
                bp_ids: list[int] = []
                tentative: list[dict[str, object]] = []
                if isinstance(raw_bps, list):
                    for bp in raw_bps:
                        if isinstance(bp, Mapping):
                            bp_id = self._next_bp_id
                            self._next_bp_id += 1
                            bp_ids.append(bp_id)
                            line = bp.get("line", 1)
                            tentative.append(
                                {
                                    "id": bp_id,
                                    "verified": True,
                                    "line": line if isinstance(line, int) else 1,
                                }
                            )
                self._pending_bp_ids[norm_key] = bp_ids
                return self._make_response(
                    request_seq=request_seq,
                    command="setBreakpoints",
                    body={"breakpoints": tentative},
                )

        return self._wrap_backend_result(
            request_seq,
            "setBreakpoints",
            bridge.set_breakpoints(arguments),
        )

    def _handle_configuration_done(self, request_seq: int) -> list[dict[str, object]]:
        with self._state_lock:
            self._client_config_done = True
            ready = self._backend_ready
            bridge = self._bridge
            if ready and bridge is not None and not self._backend_config_sent:
                self._backend_config_sent = True
                send_now = True
            elif not ready:
                self._pending_config_done_seqs.append(request_seq)
                return []
            else:
                send_now = False

        if send_now and bridge is not None:
            bridge.send_configuration_done_async(
                lambda resp: self._send_to_client(
                    self._wrap_backend_result(request_seq, "configurationDone", resp)
                )
            )
            return []
        return [self._make_response(request_seq=request_seq, command="configurationDone")]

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
        with self._state_lock:
            self._break_on_raised = "raised" in filters
            self._break_on_uncaught = "uncaught" in filters
            ready = self._backend_ready
            bridge = self._bridge
            raised = self._break_on_raised
            uncaught = self._break_on_uncaught
        if ready and bridge is not None:
            bridge.update_exception_filters(
                break_on_raised=raised,
                break_on_uncaught=uncaught,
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
        self._launched_source_path = str(program_path.resolve())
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

        # The build is acknowledged before any toolchain discovery or compilation can block, so
        # the client shows progress right after the launch and can cancel while the build runs.
        tracker = BuildProgressTracker(
            source_name=program_path.name,
            progress_enabled=bool(self._client_init_args.get("supportsProgressReporting", False)),
            emit=self._emit_partial_event,
        )
        launch = _LaunchRequest(
            request_seq=request_seq,
            arguments=arguments,
            program_path=program_path,
            resolved_cwd=resolved_cwd,
            cache_dir=cache_dir,
            compiler_root=explicit_root,
            lldb_dap_path=explicit_lldb_dap,
            tracker=tracker,
            cancellation=BuildCancellation(),
        )
        # The start events go out before the thread exists, so no update can overtake the
        # progress start it belongs to.
        for partial_event in tracker.start_events():
            self._emit_partial_event(partial_event)
        launch_thread = threading.Thread(
            target=self._run_launch,
            args=(launch,),
            name="cy-dap-launch",
            daemon=True,
        )
        with self._state_lock:
            self._launch_cancellation = launch.cancellation
            self._pending_launch_seq = request_seq
            self._launch_thread = launch_thread
        launch_thread.start()
        return []

    def _run_launch(self, launch: _LaunchRequest) -> None:
        """Build the program and start ``lldb-dap``; runs on the ``cy-dap-launch`` thread."""

        try:
            self._build_and_start(launch)
        except CyDebugBuildCancelled:
            self._abandon_launch(launch)
        except CyDebugBuildError as err:
            self._fail_launch(launch, err)
        except Exception as exc:
            # Nothing else may reach here in practice, but a thread has no caller to hand an
            # unhandled failure to, and the client must not wait on the launch forever.
            self._fail_launch(launch, CyDebugBuildError(f"{type(exc).__name__}: {exc}"))

    def _build_and_start(self, launch: _LaunchRequest) -> None:
        """Compile the program, report the build, and hand the executable to the backend."""

        root = discover_compiler_root(launch.compiler_root)
        lldb_dap = discover_lldb_dap(launch.lldb_dap_path)
        artifact = build_cy_debug_target(
            launch.program_path,
            compiler_root=root,
            cache_dir=launch.cache_dir,
            on_stage=launch.tracker.on_stage,
            cancellation=launch.cancellation,
            diagnostics=True,
        )
        self._release_launch_build(launch)
        if self._should_exit:
            # The client left while the compiler was finishing; nothing is left to start.
            return
        for partial_event in launch.tracker.finish_events():
            self._emit_partial_event(partial_event)
        self._emit_compiler_output(artifact.output_lines)
        self._start_backend_session(launch, lldb_dap=lldb_dap, artifact=artifact)

    def _fail_launch(self, launch: _LaunchRequest, error: CyDebugBuildError) -> None:
        """Report a failed build and end the session.

        The Debug Console receives every located error, while the ``launch`` response carries
        only a short summary, which is the text the client shows in its error popup.
        """

        self._release_launch_build(launch)
        self._close_bridge()
        for partial_event in launch.tracker.finish_events(failed=True):
            self._emit_partial_event(partial_event)
        for partial_event in build_failure_events(error):
            self._emit_partial_event(partial_event)
        self._emit_error_response(
            request_seq=launch.request_seq,
            command="launch",
            error_message=summarize_build_failure(error),
        )
        self._emit_event("terminated")

    def _abandon_launch(self, launch: _LaunchRequest) -> None:
        """End the session after a cancelled build without raising an error popup."""

        self._release_launch_build(launch)
        for partial_event in launch.tracker.finish_events(cancelled=True):
            self._emit_partial_event(partial_event)
        # The launch request is still owed a response, but the user cancelled on purpose.
        self._emit_error_response(
            request_seq=launch.request_seq,
            command="launch",
            error_message=_LAUNCH_CANCELLED_MESSAGE,
            error_body={
                "id": 0,
                "format": _LAUNCH_CANCELLED_MESSAGE,
                "showUser": False,
            },
        )
        self._emit_event("terminated")

    def _start_backend_session(
        self,
        launch: _LaunchRequest,
        *,
        lldb_dap: Path,
        artifact: DebugBuildArtifact,
    ) -> None:
        """Start ``lldb-dap`` for a built program and run the handshake on its own thread."""

        arguments = launch.arguments
        request_seq = launch.request_seq
        program_path = launch.program_path
        resolved_cwd = launch.resolved_cwd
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
        with self._state_lock:
            self._bridge = bridge
            self._backend_ready = False
            init_args_snapshot = dict(self._client_init_args)
            initial_raised = self._break_on_raised
            initial_uncaught = self._break_on_uncaught

        def _on_backend_launch(resp: dict[str, object]) -> None:
            wrapped = self._wrap_backend_result(request_seq, "launch", resp)
            self._send_to_client(wrapped)

        def _launch_worker() -> None:
            ok = bridge.initialize_and_launch(
                client_init_args=init_args_snapshot,
                executable_path=artifact.executable_path,
                source_program_path=program_path,
                formatter_script_path=formatter_path,
                program_args=prog_args,
                cwd=resolved_cwd,
                env=env_map,
                stop_on_entry=stop_on_entry,
                run_in_terminal=run_in_terminal,
                break_on_raised=initial_raised,
                break_on_uncaught=initial_uncaught,
                on_launch_response=_on_backend_launch,
            )
            if not ok:
                with self._state_lock:
                    stale_seqs = list(self._pending_config_done_seqs)
                    self._pending_config_done_seqs.clear()
                for cseq in stale_seqs:
                    self._send_to_client(
                        self._make_error_response(
                            request_seq=cseq,
                            command="configurationDone",
                            error_message="launch handshake failed",
                        )
                    )
                return

            while True:
                with self._state_lock:
                    gen = self._bp_generation
                    bp_snapshot = dict(self._pending_breakpoints)
                    id_snapshot = dict(self._pending_bp_ids)
                for key, bp_args in bp_snapshot.items():
                    bridge.replay_breakpoints(bp_args, id_snapshot.get(key, []))
                with self._state_lock:
                    if self._bp_generation == gen:
                        self._backend_ready = True
                        latest_raised = self._break_on_raised
                        latest_uncaught = self._break_on_uncaught
                        cfg_seqs = list(self._pending_config_done_seqs)
                        self._pending_config_done_seqs.clear()
                        send_cfg = self._client_config_done and not self._backend_config_sent
                        if send_cfg:
                            self._backend_config_sent = True
                        break

            if (latest_raised, latest_uncaught) != (initial_raised, initial_uncaught):
                bridge.update_exception_filters(
                    break_on_raised=latest_raised,
                    break_on_uncaught=latest_uncaught,
                )

            if send_cfg:
                def _on_cfg_done(resp: dict[str, object]) -> None:
                    for cseq in cfg_seqs:
                        self._send_to_client(
                            self._wrap_backend_result(cseq, "configurationDone", resp)
                        )

                bridge.send_configuration_done_async(_on_cfg_done)
            else:
                for cseq in cfg_seqs:
                    self._send_to_client(
                        self._make_response(request_seq=cseq, command="configurationDone")
                    )

        threading.Thread(
            target=_launch_worker,
            name="cy-dap-launch-handshake",
            daemon=True,
        ).start()

    def _handle_cancel(
        self,
        request_seq: int,
        arguments: Mapping[str, object],
    ) -> dict[str, object]:
        """Stop the debug build targeted by a ``cancel`` request."""

        raw_request_id = arguments.get("requestId")
        targets_build = arguments.get("progressId") == BUILD_PROGRESS_ID or (
            isinstance(raw_request_id, int) and raw_request_id == self._pending_launch_seq
        )
        if targets_build:
            self._cancel_launch_build()
        return self._make_response(request_seq=request_seq, command="cancel")

    def _cancel_launch_build(self) -> bool:
        """Kill a running debug build, if any.

        Returns:
            Whether a build was pending. The launch thread then ends the session by itself.
        """

        with self._state_lock:
            cancellation = self._launch_cancellation
        if cancellation is None:
            return False
        cancellation.cancel()
        return True

    def _join_launch_thread(self) -> None:
        """Wait briefly for the launch thread to unwind before the streams close."""

        with self._state_lock:
            thread = self._launch_thread
        if thread is not None:
            thread.join(_LAUNCH_JOIN_TIMEOUT)

    def _release_launch_build(self, launch: _LaunchRequest) -> None:
        """Forget a finished build so that later cancel requests have nothing to kill."""

        with self._state_lock:
            if self._launch_cancellation is launch.cancellation:
                self._launch_cancellation = None
            if self._pending_launch_seq == launch.request_seq:
                self._pending_launch_seq = None

    def _emit_compiler_output(self, output_lines: tuple[str, ...]) -> None:
        """Forward compiler lines other than the ``Built:`` status line to the Debug Console."""

        for line in output_lines:
            if not line.startswith("Built: "):
                self._emit_event("output", {"category": "console", "output": f"{line}\n"})

    def _emit_partial_event(self, partial_event: PartialEvent) -> None:
        """Send one ``(event name, body)`` pair produced by the build progress tracker."""

        event, body = partial_event
        self._emit_event(event, body)

    def _emit_event(self, event: str, body: Mapping[str, object] | None = None) -> None:
        """Build and send an event from any thread; see ``_emit_locked``."""

        self._emit_locked(lambda: self._make_event(event, body))

    def _emit_error_response(
        self,
        *,
        request_seq: int,
        command: str,
        error_message: str,
        error_body: Mapping[str, object] | None = None,
    ) -> None:
        """Build and send an error response from any thread; see ``_emit_locked``."""

        self._emit_locked(
            lambda: self._make_error_response(
                request_seq=request_seq,
                command=command,
                error_message=error_message,
                error_body=error_body,
            )
        )

    def _emit_locked(self, build: Callable[[], dict[str, object]]) -> None:
        """Send a built message under the lock that allocated its sequence number.

        The launch thread and the reader thread send concurrently during a build; allocating and
        writing in one lock hold keeps sequence numbers increasing on the wire.
        """

        with self._writer_lock:
            self._send_to_client(build())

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
        with self._state_lock:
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
            try:
                write_dap_message(writer, payload)
            except (OSError, ValueError):
                # The client closed the stream while a background thread was still reporting;
                # there is nobody left to deliver to.
                return

    def _close_bridge(self) -> None:
        with self._state_lock:
            bridge = self._bridge
            self._bridge = None
            self._backend_ready = False
        if bridge is not None:
            bridge.close()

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
        error_body: Mapping[str, object] | None = None,
    ) -> dict[str, object]:
        payload: dict[str, object] = {
            "seq": self._allocate_seq(),
            "type": "response",
            "request_seq": request_seq,
            "success": False,
            "command": command,
            "message": error_message,
        }
        if error_body is not None:
            payload["body"] = {"error": dict(error_body)}
        return payload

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
