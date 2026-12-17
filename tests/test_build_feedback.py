"""Unit tests for the streamable debug build driver and the DAP build progress events."""

from __future__ import annotations

import io
import os
import re
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import cast

import pytest

from cy_lang_dap import CyDebugAdapterServer, encode_dap_message, read_dap_message
from cy_lang_dap.build_progress import (
    BUILD_FAILED_EVENT,
    BUILD_PROGRESS_ID,
    UP_TO_DATE_STAGE,
    BuildProgressTracker,
    PartialEvent,
    build_failure_events,
    diagnostic_text,
    summarize_build_failure,
)
from cy_lang_dap.compiler_driver import (
    BuildCancellation,
    BuildDiagnostic,
    CyDebugBuildCancelled,
    CyDebugBuildError,
    build_cy_debug_target,
)
from dap_test_client import DapTestClient
from fake_compiler import write_fake_compiler

# Upper bound for steps that wait on a background thread or process.
_WAIT_TIMEOUT: float = 10.0

_COMPILING_LINE = "Cy: 正在编译 main.cy …\n"


def _write_source(directory: Path, name: str) -> Path:
    """Write a trivial Cy source file and return its path."""
    path = directory / name
    _ = path.write_text("def main() -> int64:\n    return 0\n", encoding="utf-8")
    return path


def _process_alive(pid: int) -> bool:
    """Report whether a process with the given pid still exists."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _wait_for_pid_file(path: Path) -> int:
    """Wait until a fake compiler has written its pid, and return it.

    Raises:
        TimeoutError: If the pid file does not contain a number in time.
    """

    deadline = time.monotonic() + _WAIT_TIMEOUT
    while True:
        try:
            return int(path.read_text(encoding="utf-8"))
        except FileNotFoundError, ValueError:
            # The file is created empty before the pid is written into it.
            if time.monotonic() > deadline:
                raise TimeoutError(f"Timed out waiting for {path.name}") from None
            time.sleep(0.01)


def _event_names(events: list[dict[str, object]]) -> list[str]:
    """Return the names of the events, in arrival order."""
    return [str(event.get("event")) for event in events]


def _output_bodies(events: list[dict[str, object]]) -> list[dict[str, object]]:
    """Return the bodies of the ``output`` events, in arrival order."""
    return [
        cast(dict[str, object], event["body"]) for event in events if event.get("event") == "output"
    ]


def _event_after_start(event_name: str) -> Callable[[list[dict[str, object]]], bool]:
    """Return a ``wait_until`` condition for ``event_name`` seen after ``progressStart``."""

    def condition(events: list[dict[str, object]]) -> bool:
        names = _event_names(events)
        return "progressStart" in names and event_name in names[names.index("progressStart") :]

    return condition


def _fake_toolchain(tmp_path: Path) -> tuple[Path, Path]:
    """Return a fake compiler root and an executable standing in for ``lldb-dap``."""
    root = write_fake_compiler(tmp_path / "compiler")
    lldb_dap = tmp_path / "lldb-dap"
    lldb_dap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    lldb_dap.chmod(0o755)
    return root, lldb_dap


def _launch_arguments(source: Path, root: Path, lldb_dap: Path) -> dict[str, object]:
    """Return launch arguments that use the fake compiler and the fake ``lldb-dap``."""
    return {
        "program": str(source),
        "compilerRoot": str(root),
        "lldbDapPath": str(lldb_dap),
        "buildCacheDir": str(source.parent / ".cache"),
    }


def _env_trace(executable: Path) -> str:
    """Return the ``CY_PROGRESS`` value that the fake compiler saw for this executable."""
    trace = executable.with_name(f"{executable.name}.env")
    return trace.read_text(encoding="utf-8")


def test_tracker_reports_only_console_lines_without_progress_support() -> None:
    events: list[PartialEvent] = []
    tracker = BuildProgressTracker(
        source_name="main.cy", progress_enabled=False, emit=events.append
    )

    start = tracker.start_events()
    tracker.on_stage("hir.load_semantic")
    finish = tracker.finish_events()

    assert start == [("output", {"category": "console", "output": _COMPILING_LINE})]
    assert events == []
    assert len(finish) == 1
    assert finish[0][0] == "output"
    done = str(cast(dict[str, object], finish[0][1])["output"])
    assert re.fullmatch(r"Cy: 构建完成（\d+\.\d\d 秒），正在启动调试器 …\n", done)


def test_tracker_reports_each_distinct_stage_once() -> None:
    events: list[PartialEvent] = []
    tracker = BuildProgressTracker(source_name="main.cy", progress_enabled=True, emit=events.append)

    assert tracker.start_events() == [
        ("output", {"category": "console", "output": _COMPILING_LINE}),
        (
            "progressStart",
            {
                "progressId": BUILD_PROGRESS_ID,
                "title": "Cy 调试构建",
                "message": "正在编译 main.cy …",
                "cancellable": True,
            },
        ),
    ]
    # ``parse.cst`` is not reported, and a repeated stage keeps the status bar unchanged.
    for stage in ("hir.load_semantic", "parse.cst", "llvm.codegen", "llvm.codegen"):
        tracker.on_stage(stage)

    assert events == [
        (
            "progressUpdate",
            {"progressId": BUILD_PROGRESS_ID, "message": "正在编译 main.cy：语义分析…"},
        ),
        (
            "progressUpdate",
            {"progressId": BUILD_PROGRESS_ID, "message": "正在编译 main.cy：生成 LLVM IR…"},
        ),
    ]


def test_tracker_announces_an_up_to_date_build() -> None:
    events: list[PartialEvent] = []
    tracker = BuildProgressTracker(source_name="main.cy", progress_enabled=True, emit=events.append)

    _ = tracker.start_events()
    # Only the compiler's build driver decides whether a target is current; the adapter
    # turns its single stage into one status-bar update instead of "compiling".
    tracker.on_stage(UP_TO_DATE_STAGE)

    assert events == [
        (
            "progressUpdate",
            {"progressId": BUILD_PROGRESS_ID, "message": "main.cy 已是最新，跳过编译"},
        ),
    ]


def test_tracker_finish_reflects_how_the_build_ended() -> None:
    def finish_messages(**kwargs: bool) -> list[str]:
        events: list[PartialEvent] = []
        tracker = BuildProgressTracker(
            source_name="main.cy", progress_enabled=True, emit=events.append
        )
        return [
            str(cast(dict[str, object], body).get("message") or payload.get("output"))
            for _, body in tracker.finish_events(**kwargs)
            for payload in (cast(dict[str, object], body),)
        ]

    assert finish_messages()[0] == "构建完成"
    assert finish_messages(failed=True) == ["构建失败"]
    assert finish_messages(cancelled=True) == ["已取消", "Cy: 已取消编译。\n"]


def test_failure_events_turn_located_errors_into_console_output_with_a_source() -> None:
    error = CyDebugBuildError(
        "boom",
        diagnostics=(
            BuildDiagnostic(path="/tmp/a.cy", line=2, column=5, message="one"),
            BuildDiagnostic(path="/tmp/a.cy", line=3, column=1, message="two"),
        ),
    )

    assert build_failure_events(error) == [
        ("output", {"category": "stderr", "output": "Cy 调试构建失败:\n"}),
        (
            "output",
            {
                "category": "stderr",
                "output": "/tmp/a.cy:2:5: error: one\n",
                "source": {"name": "a.cy", "path": "/tmp/a.cy"},
                "line": 2,
                "column": 5,
            },
        ),
        (
            "output",
            {
                "category": "stderr",
                "output": "/tmp/a.cy:3:1: error: two\n",
                "source": {"name": "a.cy", "path": "/tmp/a.cy"},
                "line": 3,
                "column": 1,
            },
        ),
        (
            BUILD_FAILED_EVENT,
            {
                "message": (
                    "Cy 调试构建失败: /tmp/a.cy:2:5: error: one（另有 1 条错误）\n"
                    "完整编译输出见 Debug Console。"
                ),
                "diagnostics": [
                    {"path": "/tmp/a.cy", "line": 2, "column": 5, "message": "one"},
                    {"path": "/tmp/a.cy", "line": 3, "column": 1, "message": "two"},
                ],
            },
        ),
    ]


def test_failure_events_echo_raw_output_when_no_location_is_known() -> None:
    error = CyDebugBuildError("boom", output=("line one", "line two"))

    assert build_failure_events(error) == [
        ("output", {"category": "stderr", "output": "Cy 调试构建失败:\n"}),
        ("output", {"category": "stderr", "output": "line one\n"}),
        ("output", {"category": "stderr", "output": "line two\n"}),
        (
            BUILD_FAILED_EVENT,
            {"message": "Cy 调试构建失败:\nline one\nline two", "diagnostics": []},
        ),
    ]


def test_summary_bounds_raw_compiler_output() -> None:
    error = CyDebugBuildError("boom", output=("x" * 500,))

    summary = summarize_build_failure(error)

    assert summary.startswith("Cy 调试构建失败:\n")
    assert len(summary) < 500
    assert summary.endswith("…")


def test_summary_falls_back_to_the_exception_message() -> None:
    assert summarize_build_failure(CyDebugBuildError("toolchain missing")) == (
        "Cy 调试构建失败:\ntoolchain missing"
    )


def test_diagnostic_text_follows_the_compiler_line_convention() -> None:
    assert (
        diagnostic_text(BuildDiagnostic(path="/tmp/a.cy", line=2, column=5, message="one"))
        == "/tmp/a.cy:2:5: error: one"
    )
    assert (
        diagnostic_text(BuildDiagnostic(path="/tmp/a.cy", line=None, column=None, message="one"))
        == "/tmp/a.cy: error: one"
    )


def test_build_streams_stages_and_keeps_the_other_output(tmp_path: Path) -> None:
    root = write_fake_compiler(tmp_path / "compiler")
    source = _write_source(tmp_path, "good.cy")
    stages: list[str] = []

    artifact = build_cy_debug_target(
        source, compiler_root=root, on_stage=stages.append, diagnostics=True
    )

    assert stages == ["hir.load_semantic", "parse.cst", "llvm.codegen", "llvm.codegen"]
    assert artifact.output_lines == ("warning: something", f"Built: {artifact.executable_path}")
    assert artifact.source_path == source.resolve()
    assert artifact.executable_path.is_file()
    assert _env_trace(artifact.executable_path) == "1"


def test_build_leaves_progress_opt_in_unset_without_a_stage_callback(tmp_path: Path) -> None:
    root = write_fake_compiler(tmp_path / "compiler")
    source = _write_source(tmp_path, "good.cy")

    artifact = build_cy_debug_target(source, compiler_root=root)

    assert _env_trace(artifact.executable_path) == "<unset>"


def test_up_to_date_build_reports_one_stage_and_keeps_its_status_line(tmp_path: Path) -> None:
    root = write_fake_compiler(tmp_path / "compiler")
    source = _write_source(tmp_path, "fresh.cy")
    stages: list[str] = []

    artifact = build_cy_debug_target(
        source, compiler_root=root, on_stage=stages.append, diagnostics=True
    )

    assert stages == [UP_TO_DATE_STAGE]
    assert artifact.output_lines == (
        f"Up to date: {artifact.executable_path}",
        f"Built: {artifact.executable_path}",
    )
    assert artifact.executable_path.is_file()


def test_failed_build_carries_output_and_located_diagnostics(tmp_path: Path) -> None:
    root = write_fake_compiler(tmp_path / "compiler")
    source = _write_source(tmp_path, "fail.cy")

    with pytest.raises(CyDebugBuildError) as excinfo:
        build_cy_debug_target(source, compiler_root=root, diagnostics=True)

    error = excinfo.value
    assert not isinstance(error, CyDebugBuildCancelled)
    assert error.output == (f"{source.resolve()}:3:7: error: boom",)
    assert error.diagnostics == (
        BuildDiagnostic(path=str(source.resolve()), line=3, column=7, message="boom"),
    )
    assert str(error) == f"{source.resolve()}:3:7: error: boom"


def test_failed_build_has_no_locations_without_the_diagnostics_flag(tmp_path: Path) -> None:
    root = write_fake_compiler(tmp_path / "compiler")
    source = _write_source(tmp_path, "fail.cy")

    with pytest.raises(CyDebugBuildError) as excinfo:
        build_cy_debug_target(source, compiler_root=root)

    assert excinfo.value.diagnostics == ()
    assert excinfo.value.output == (f"{source.resolve()}:3:7: error: boom",)


def test_malformed_diagnostics_file_is_ignored(tmp_path: Path) -> None:
    root = write_fake_compiler(tmp_path / "compiler")
    source = _write_source(tmp_path, "baddiag.cy")

    with pytest.raises(CyDebugBuildError) as excinfo:
        build_cy_debug_target(source, compiler_root=root, diagnostics=True)

    assert excinfo.value.diagnostics == ()


def test_build_fails_when_no_executable_is_produced(tmp_path: Path) -> None:
    root = write_fake_compiler(tmp_path / "compiler")
    source = _write_source(tmp_path, "noexe.cy")

    with pytest.raises(CyDebugBuildError, match="未生成可执行文件"):
        build_cy_debug_target(source, compiler_root=root)


def test_build_fails_before_running_the_compiler_for_a_missing_source(tmp_path: Path) -> None:
    root = write_fake_compiler(tmp_path / "compiler")

    with pytest.raises(CyDebugBuildError, match="不存在"):
        build_cy_debug_target(tmp_path / "missing.cy", compiler_root=root)


def test_cancelling_kills_the_running_compiler(tmp_path: Path) -> None:
    root = write_fake_compiler(tmp_path / "compiler")
    source = _write_source(tmp_path, "sleep.cy")
    cancellation = BuildCancellation()
    outcome: list[Exception] = []

    def build() -> None:
        try:
            build_cy_debug_target(
                source, compiler_root=root, cancellation=cancellation, diagnostics=True
            )
        except Exception as error:
            outcome.append(error)

    worker = threading.Thread(target=build, daemon=True)
    worker.start()
    compiler_pid = _wait_for_pid_file(source.with_suffix(".pid"))

    cancellation.cancel()
    worker.join(_WAIT_TIMEOUT)

    assert not worker.is_alive()
    assert len(outcome) == 1
    assert isinstance(outcome[0], CyDebugBuildCancelled)
    assert not _process_alive(compiler_pid)


def test_cancel_requested_before_the_compiler_starts_is_honored(tmp_path: Path) -> None:
    root = write_fake_compiler(tmp_path / "compiler")
    source = _write_source(tmp_path, "sleep.cy")
    cancellation = BuildCancellation()
    cancellation.cancel()

    started = time.monotonic()
    with pytest.raises(CyDebugBuildCancelled):
        build_cy_debug_target(source, compiler_root=root, cancellation=cancellation)
    assert time.monotonic() - started < _WAIT_TIMEOUT

    pid_path = source.with_suffix(".pid")
    if pid_path.exists():
        assert not _process_alive(int(pid_path.read_text(encoding="utf-8")))


@pytest.mark.parametrize(
    ("progress_enabled", "expected_events"),
    [
        (False, ["initialized", "output", "output", "output", "cyBuildFailed", "terminated"]),
        (
            True,
            [
                "initialized",
                "output",
                "progressStart",
                "progressUpdate",
                "progressUpdate",
                "progressEnd",
                "output",
                "output",
                "cyBuildFailed",
                "terminated",
            ],
        ),
    ],
)
def test_launch_failure_reports_located_errors_in_order(
    tmp_path: Path, progress_enabled: bool, expected_events: list[str]
) -> None:
    """A failing build ends the session; progress events wrap the report only if supported."""

    root, lldb_dap = _fake_toolchain(tmp_path)
    fail_cy = _write_source(tmp_path, "fail.cy")
    client = DapTestClient()
    try:
        init_arguments: dict[str, object] = {"adapterID": "cy"}
        if progress_enabled:
            init_arguments["supportsProgressReporting"] = True
        _ = client.request("initialize", init_arguments)
        launch_seq = client.send("launch", _launch_arguments(fail_cy, root, lldb_dap))
        launch_resp = client.wait_response(launch_seq)
        _ = client.wait_event("terminated")
        events = list(client.all_events)
    finally:
        client.close()

    assert _event_names(events) == expected_events
    assert launch_resp["success"] is False
    assert str(launch_resp.get("message", "")).startswith(
        f"Cy 调试构建失败: {fail_cy.resolve()}:3:7: error: boom"
    )

    outputs = _output_bodies(events)
    assert str(outputs[0]["output"]) == "Cy: 正在编译 fail.cy …\n"
    assert [body for body in outputs if "source" in body] == [
        {
            "category": "stderr",
            "output": f"{fail_cy.resolve()}:3:7: error: boom\n",
            "source": {"name": "fail.cy", "path": str(fail_cy.resolve())},
            "line": 3,
            "column": 7,
        }
    ]
    failed = next(event for event in events if event.get("event") == BUILD_FAILED_EVENT)
    assert cast(dict[str, object], failed["body"])["diagnostics"] == [
        {"path": str(fail_cy.resolve()), "line": 3, "column": 7, "message": "boom"}
    ]


@pytest.mark.parametrize(
    ("stop_command", "selector"),
    [("cancel", "progressId"), ("cancel", "requestId"), ("terminate", None)],
)
def test_stopping_the_session_during_a_build_kills_the_compiler(
    tmp_path: Path, stop_command: str, selector: str | None
) -> None:
    """``cancel`` and ``terminate`` stop the compiler and end the session without an error."""

    root, lldb_dap = _fake_toolchain(tmp_path)
    slow_cy = _write_source(tmp_path, "sleep.cy")
    client = DapTestClient()
    try:
        _ = client.request("initialize", {"adapterID": "cy", "supportsProgressReporting": True})
        launch_seq = client.send("launch", _launch_arguments(slow_cy, root, lldb_dap))
        _ = client.wait_until(_event_after_start("progressUpdate"))
        compiler_pid = _wait_for_pid_file(slow_cy.with_suffix(".pid"))
        assert _process_alive(compiler_pid)

        # The reader thread is free during the build, so the stop request is answered at once.
        stop_arguments: dict[str, object] = {}
        if selector == "progressId":
            stop_arguments[selector] = BUILD_PROGRESS_ID
        elif selector is not None:
            stop_arguments[selector] = launch_seq
        stopped = client.request(stop_command, stop_arguments, timeout=_WAIT_TIMEOUT)
        assert stopped["success"] is True

        launch_resp = client.wait_response(launch_seq, timeout=_WAIT_TIMEOUT)
        events = client.wait_until(
            lambda received: "terminated" in _event_names(received), timeout=_WAIT_TIMEOUT
        )
    finally:
        client.close()

    assert not _process_alive(compiler_pid)
    assert launch_resp["success"] is False
    # A cancel is the user's decision: the response completes the launch, but quietly.
    assert launch_resp["body"] == {
        "error": {"id": 0, "format": "已取消 Cy 调试构建", "showUser": False}
    }
    names = _event_names(events)
    assert names.count("terminated") == 1
    assert names[-1] == "terminated"
    assert BUILD_FAILED_EVENT not in names
    end = next(event for event in events if event.get("event") == "progressEnd")
    assert cast(dict[str, object], end["body"])["message"] == "已取消"
    assert "Cy: 已取消编译。\n" in [str(body["output"]) for body in _output_bodies(events)]


def test_disconnect_during_a_build_kills_the_compiler_and_exits_cleanly(tmp_path: Path) -> None:
    root, lldb_dap = _fake_toolchain(tmp_path)
    slow_cy = _write_source(tmp_path, "sleep.cy")
    client = DapTestClient()
    try:
        _ = client.request("initialize", {"adapterID": "cy", "supportsProgressReporting": True})
        _ = client.send("launch", _launch_arguments(slow_cy, root, lldb_dap))
        _ = client.wait_until(_event_after_start("progressUpdate"))
        compiler_pid = _wait_for_pid_file(slow_cy.with_suffix(".pid"))
        assert _process_alive(compiler_pid)

        disconnected = client.request("disconnect", {}, timeout=_WAIT_TIMEOUT)
        assert disconnected["success"] is True
        exit_code = client.proc.wait(timeout=_WAIT_TIMEOUT)
    finally:
        client.close()

    assert exit_code == 0
    assert not _process_alive(compiler_pid)


def test_cancel_for_an_unrelated_request_leaves_the_build_running(tmp_path: Path) -> None:
    root, lldb_dap = _fake_toolchain(tmp_path)
    slow_cy = _write_source(tmp_path, "sleep.cy")
    client = DapTestClient()
    try:
        _ = client.request("initialize", {"adapterID": "cy", "supportsProgressReporting": True})
        launch_seq = client.send("launch", _launch_arguments(slow_cy, root, lldb_dap))
        _ = client.wait_until(_event_after_start("progressUpdate"))
        compiler_pid = _wait_for_pid_file(slow_cy.with_suffix(".pid"))

        assert client.request("cancel", {"progressId": "other-progress"})["success"] is True
        assert client.request("cancel", {"requestId": launch_seq + 100})["success"] is True
        time.sleep(0.3)
        assert _process_alive(compiler_pid)

        assert client.request("cancel", {"progressId": BUILD_PROGRESS_ID})["success"] is True
        launch_resp = client.wait_response(launch_seq)
        _ = client.wait_event("terminated")
    finally:
        client.close()

    assert launch_resp["success"] is False
    assert not _process_alive(compiler_pid)


def test_cancel_without_a_pending_build_is_answered() -> None:
    """``cancel`` needs neither a running build nor progress support to be answered."""

    request_bytes = b"".join(
        encode_dap_message(message)
        for message in (
            {"seq": 1, "type": "request", "command": "initialize", "arguments": {}},
            {"seq": 2, "type": "request", "command": "cancel", "arguments": {}},
            {"seq": 3, "type": "request", "command": "disconnect", "arguments": {}},
        )
    )
    writer = io.BytesIO()

    CyDebugAdapterServer().serve_streams(io.BytesIO(request_bytes), writer)

    stream = io.BytesIO(writer.getvalue())
    replies: list[dict[str, object]] = []
    while (message := read_dap_message(stream)) is not None:
        replies.append(message)
    assert [str(reply.get("command") or reply.get("event")) for reply in replies] == [
        "initialize",
        "initialized",
        "cancel",
        "disconnect",
    ]
    assert all(reply.get("success") is True for reply in replies if reply.get("command"))
