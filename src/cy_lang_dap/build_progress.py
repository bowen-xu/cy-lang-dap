"""DAP progress and build-failure events for the automatic ``-g`` debug build on ``launch``.

The adapter reports the build through the standard DAP progress events, so VS Code shows a
status-bar indicator with a Cancel button while the compiler runs, and it reports failures as
``output`` events that carry a source location, which VS Code renders as a clickable link.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Final

from cy_lang_dap.compiler_driver import BuildDiagnostic, CyDebugBuildError

__all__: list[str] = [
    "BUILD_FAILED_EVENT",
    "BUILD_PROGRESS_ID",
    "UP_TO_DATE_STAGE",
    "PartialEvent",
    "BuildProgressTracker",
    "build_failure_events",
    "diagnostic_text",
    "summarize_build_failure",
]

BUILD_PROGRESS_ID: Final[str] = "cy-build"
BUILD_FAILED_EVENT: Final[str] = "cyBuildFailed"
# Emitted by ``cy build`` instead of the compile stages when the compiler's build driver
# finds the target already current. The adapter never decides this itself.
UP_TO_DATE_STAGE: Final[str] = "build.up_to_date"

# Longest raw compiler text that is echoed into the launch failure popup.
_SUMMARY_LIMIT: Final[int] = 400

# Partial DAP events as ``(event name, body or None)``; the server allocates sequence numbers.
type PartialEvent = tuple[str, dict[str, object] | None]

# Top-level compiler stage names (``cyc.profiler`` stage identifiers) mapped to the text shown
# in the status bar. Stages too fine-grained to be useful are left out, and unknown stages are
# ignored so compiler refactors never break the adapter.
STAGE_LABELS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "compile.cache.lookup": "检查编译缓存",
        "hir.load_semantic": "语义分析",
        "hir.post_inference.monomorphize": "单态化",
        "hir.post_inference.name_resolution": "名称解析",
        "hir.post_inference.type_inference": "类型检查",
        "mir.lower": "MIR 降低",
        "llvm.codegen": "生成 LLVM IR",
        "llvm.prepare": "准备依赖 IR",
        "llvm.optimize": "优化 LLVM IR",
        "support.interface_abi.validate": "校验接口 ABI",
        "support.native_link_ir": "链接标准库",
        "build.emit_object": "生成目标文件",
        "build.link_exe": "链接可执行文件",
        UP_TO_DATE_STAGE: "已是最新",
    }
)


class BuildProgressTracker:
    """Track one debug build and produce the DAP events that report it to the client."""

    _source_name: str
    _progress_enabled: bool
    _emit: Callable[[PartialEvent], None]
    _started_at: float
    _last_label: str | None

    def __init__(
        self,
        *,
        source_name: str,
        progress_enabled: bool,
        emit: Callable[[PartialEvent], None],
    ) -> None:
        """Bind the tracker to a source file and to the sink that sends events.

        Args:
            source_name: File name shown in the status bar and console.
            progress_enabled: Whether the client supports DAP progress events.
            emit: Sink that forwards one partial event to the client.
        """

        self._source_name = source_name
        self._progress_enabled = progress_enabled
        self._emit = emit
        self._started_at = time.perf_counter()
        self._last_label = None

    def start_events(self) -> list[PartialEvent]:
        """Return the console line and ``progressStart`` sent before the compiler runs."""

        events: list[PartialEvent] = [
            ("output", {"category": "console", "output": f"Cy: 正在编译 {self._source_name} …\n"})
        ]
        if self._progress_enabled:
            events.append(
                (
                    "progressStart",
                    {
                        "progressId": BUILD_PROGRESS_ID,
                        "title": "Cy 调试构建",
                        "message": f"正在编译 {self._source_name} …",
                        "cancellable": True,
                    },
                )
            )
        return events

    def on_stage(self, stage: str) -> None:
        """Forward a compiler stage as ``on_stage`` callback of ``build_cy_debug_target``."""

        event = self.stage_event(stage)
        if event is not None:
            self._emit(event)

    def stage_event(self, stage: str) -> PartialEvent | None:
        """Return a ``progressUpdate`` when the stage changes what the status bar shows."""

        if not self._progress_enabled:
            return None
        label = STAGE_LABELS.get(stage)
        if label is None or label == self._last_label:
            return None
        self._last_label = label
        if stage == UP_TO_DATE_STAGE:
            message = f"{self._source_name} 已是最新，跳过编译"
        else:
            message = f"正在编译 {self._source_name}：{label}…"
        return ("progressUpdate", {"progressId": BUILD_PROGRESS_ID, "message": message})

    def finish_events(self, *, failed: bool = False, cancelled: bool = False) -> list[PartialEvent]:
        """Return ``progressEnd`` and the closing console line for the build.

        Args:
            failed: Whether the build failed; failures emit their own report afterwards.
            cancelled: Whether the build was cancelled by the client.

        Returns:
            The progress end event, plus a console line unless the build failed.
        """

        events: list[PartialEvent] = []
        if self._progress_enabled:
            end_message = "已取消" if cancelled else "构建失败" if failed else "构建完成"
            events.append(
                ("progressEnd", {"progressId": BUILD_PROGRESS_ID, "message": end_message})
            )
        if cancelled:
            events.append(("output", {"category": "console", "output": "Cy: 已取消编译。\n"}))
        elif not failed:
            elapsed = time.perf_counter() - self._started_at
            events.append(
                (
                    "output",
                    {
                        "category": "console",
                        "output": f"Cy: 构建完成（{elapsed:.2f} 秒），正在启动调试器 …\n",
                    },
                )
            )
        return events


def build_failure_events(error: CyDebugBuildError) -> list[PartialEvent]:
    """Return the events that report a failed build to the client.

    Args:
        error: Build failure raised by ``build_cy_debug_target``.

    Returns:
        An ``output`` line announcing the failure, one ``output`` event per located diagnostic
        or raw compiler line, and finally the ``cyBuildFailed`` custom event.
    """

    events: list[PartialEvent] = [
        ("output", {"category": "stderr", "output": "Cy 调试构建失败:\n"})
    ]
    if error.diagnostics:
        events.extend(_diagnostic_output_event(item) for item in error.diagnostics)
    else:
        events.extend(
            ("output", {"category": "stderr", "output": f"{line}\n"}) for line in error.output
        )
    events.append(
        (
            BUILD_FAILED_EVENT,
            {
                "message": summarize_build_failure(error),
                "diagnostics": [_diagnostic_body(item) for item in error.diagnostics],
            },
        )
    )
    return events


def summarize_build_failure(error: CyDebugBuildError) -> str:
    """Return the short text of the launch failure popup.

    Args:
        error: Build failure raised by ``build_cy_debug_target``.

    Returns:
        The first located diagnostic plus a pointer to the Debug Console, or a bounded excerpt
        of the raw compiler output when no location is known.
    """

    if error.diagnostics:
        summary = f"Cy 调试构建失败: {diagnostic_text(error.diagnostics[0])}"
        remaining = len(error.diagnostics) - 1
        if remaining > 0:
            summary = f"{summary}（另有 {remaining} 条错误）"
        return f"{summary}\n完整编译输出见 Debug Console。"
    text = "\n".join(error.output).strip() or str(error)
    excerpt = text[:_SUMMARY_LIMIT]
    if len(text) > _SUMMARY_LIMIT:
        excerpt = f"{excerpt}…"
    return f"Cy 调试构建失败:\n{excerpt}"


def diagnostic_text(diagnostic: BuildDiagnostic) -> str:
    """Render a located diagnostic in the ``path:line:column: error: message`` convention."""

    prefix = diagnostic.path
    if diagnostic.line is not None and diagnostic.column is not None:
        prefix = f"{prefix}:{diagnostic.line}:{diagnostic.column}"
    return f"{prefix}: error: {diagnostic.message}"


def _diagnostic_output_event(diagnostic: BuildDiagnostic) -> PartialEvent:
    body: dict[str, object] = {
        "category": "stderr",
        "output": f"{diagnostic_text(diagnostic)}\n",
    }
    # A source location turns the line into a link in the Debug Console.
    if diagnostic.line is not None and diagnostic.column is not None:
        body["source"] = {
            "name": os.path.basename(diagnostic.path),
            "path": diagnostic.path,
        }
        body["line"] = diagnostic.line
        body["column"] = diagnostic.column
    return ("output", body)


def _diagnostic_body(diagnostic: BuildDiagnostic) -> dict[str, object]:
    return {
        "path": diagnostic.path,
        "line": diagnostic.line,
        "column": diagnostic.column,
        "message": diagnostic.message,
    }
