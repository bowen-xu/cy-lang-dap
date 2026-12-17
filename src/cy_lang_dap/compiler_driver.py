"""Locate ``lldb-dap`` and ``cyc`` and run streamable, cancellable ``-g`` debug builds."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, cast

from cy_lang_dap.manifest_loader import LoadedDebugManifest, load_debug_manifest

__all__: list[str] = [
    "PROGRESS_LINE_PREFIX",
    "BuildCancellation",
    "BuildDiagnostic",
    "CyDebugBuildCancelled",
    "CyDebugBuildError",
    "DebugBuildArtifact",
    "build_cy_debug_target",
    "discover_compiler_root",
    "discover_lldb_dap",
]

# Mirrors ``cyc.profiler.PROGRESS_LINE_PREFIX``: with ``CY_PROGRESS=1`` the compiler prefixes
# every streamed stage line with this marker. It is duplicated instead of imported so that
# loading the adapter never imports the compiler package.
PROGRESS_LINE_PREFIX: Final[str] = "##cy-progress##"

type StageCallback = Callable[[str], None]


class CyDebugBuildError(Exception):
    """Raised when automatic ``.cy`` debug compilation fails before launch.

    Attributes:
        output: Compiler output lines that were not progress markers.
        diagnostics: Located compile errors read from ``--diagnostics-json``, when available.
    """

    output: tuple[str, ...]
    diagnostics: tuple[BuildDiagnostic, ...]

    def __init__(
        self,
        message: str,
        *,
        output: Sequence[str] = (),
        diagnostics: Sequence[BuildDiagnostic] = (),
    ) -> None:
        super().__init__(message)
        self.output = tuple(output)
        self.diagnostics = tuple(diagnostics)


class CyDebugBuildCancelled(CyDebugBuildError):
    """Raised when a running debug build was cancelled before it produced an executable."""


@dataclass(frozen=True, slots=True)
class BuildDiagnostic:
    """A located compile error reported by ``cy build --diagnostics-json``."""

    path: str
    line: int | None
    column: int | None
    message: str


@dataclass(slots=True)
class BuildCancellation:
    """Let the DAP reader thread cancel a build that runs on the launch thread.

    Cancelling kills the compiler process group immediately, which unblocks the output read
    on the launch thread and guarantees no orphaned compiler outlives the debug session.
    """

    cancel_event: threading.Event = field(default_factory=threading.Event)
    _process: subprocess.Popen[str] | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def is_cancelled(self) -> bool:
        """Report whether cancellation has been requested."""

        return self.cancel_event.is_set()

    def attach(self, process: subprocess.Popen[str]) -> None:
        """Bind the freshly spawned compiler process.

        A cancel request that raced with the spawn is honored here, because the cancelling
        thread found no process to kill at the time.
        """

        with self._lock:
            self._process = process
            already_cancelled = self.cancel_event.is_set()
        if already_cancelled:
            _kill_process_group(process)

    def cancel(self) -> None:
        """Request cancellation and kill the compiler process group if it is still running."""

        self.cancel_event.set()
        with self._lock:
            process = self._process
        if process is not None and process.poll() is None:
            _kill_process_group(process)


@dataclass(frozen=True, slots=True)
class DebugBuildArtifact:
    """Hold the executable and sidecar manifest produced by a ``-g`` debug build.

    Attributes:
        source_path: Resolved ``.cy`` file that was compiled.
        executable_path: Native executable with DWARF debug info.
        manifest_path: Sidecar ``.cy-debug.json`` path, which may be absent.
        manifest: Loaded sidecar manifest, or an empty manifest when the file is absent.
        output_lines: Compiler output lines other than status and progress markers.
    """

    source_path: Path
    executable_path: Path
    manifest_path: Path
    manifest: LoadedDebugManifest
    output_lines: tuple[str, ...] = ()


def discover_compiler_root(explicit_root: Path | None = None) -> Path:
    """Locate the main repository root directory containing ``cyc/``."""

    candidates: list[Path] = []
    if explicit_root is not None:
        candidates.append(explicit_root)
    env_root = os.environ.get("CY_COMPILER_ROOT")
    if env_root:
        candidates.append(Path(env_root))
    # dap/ lives under <root>/dap in the main repository.
    candidates.append(Path(__file__).resolve().parents[3])
    candidates.append(Path.cwd())

    for candidate in candidates:
        resolved = candidate.resolve()
        if (resolved / "cyc" / "main.py").is_file():
            return resolved
    raise CyDebugBuildError(
        "无法定位 Cy 编译器根目录（缺少 cyc/main.py）；请设置 cy.compilerRoot 或 CY_COMPILER_ROOT。"
    )


def discover_lldb_dap(explicit_path: Path | None = None) -> Path:
    """Auto-detect an available local ``lldb-dap`` executable path."""

    candidates: list[str] = []
    if explicit_path is not None:
        candidates.append(str(explicit_path))
    env_dap = os.environ.get("CY_LLDB_DAP")
    if env_dap:
        candidates.append(env_dap)
    candidates.extend(
        [
            "/opt/homebrew/opt/lldb/bin/lldb-dap",
            "/usr/local/opt/lldb/bin/lldb-dap",
            "/opt/homebrew/opt/llvm/bin/lldb-dap",
            "/usr/local/opt/llvm/bin/lldb-dap",
        ]
    )
    which_dap = shutil.which("lldb-dap")
    if which_dap:
        candidates.append(which_dap)
    xcrun = shutil.which("xcrun")
    if xcrun:
        proc = subprocess.run(
            [xcrun, "--find", "lldb-dap"],
            capture_output=True,
            text=True,
            check=False,
        )
        found = proc.stdout.strip()
        if proc.returncode == 0 and found:
            candidates.append(found)

    for raw in candidates:
        path = Path(raw)
        if path.is_file() and os.access(path, os.X_OK):
            return path.resolve()
    raise CyDebugBuildError(
        "未找到幕后原生调试引擎 lldb-dap（已检查 /opt/homebrew/opt/llvm/bin/lldb-dap 与 PATH）。"
    )


def build_cy_debug_target(
    source_path: Path,
    *,
    compiler_root: Path,
    cache_dir: Path | None = None,
    on_stage: StageCallback | None = None,
    cancellation: BuildCancellation | None = None,
    diagnostics: bool = False,
) -> DebugBuildArtifact:
    """Run ``build -g`` on the given ``.cy`` source to emit DWARF and a sidecar manifest.

    Args:
        source_path: ``.cy`` file to compile.
        compiler_root: Repository root that contains ``cyc/``.
        cache_dir: Directory for the executable; defaults to ``.cache/cy-debug`` beside the source.
        on_stage: Receives top-level compiler stage names while the build runs.
        cancellation: Handle that another thread uses to cancel the build.
        diagnostics: Ask the compiler for ``--diagnostics-json`` so failures carry locations.

    Returns:
        The executable, the sidecar manifest, and any non-status compiler output lines.

    Raises:
        CyDebugBuildCancelled: If ``cancellation`` was triggered while the compiler ran.
        CyDebugBuildError: If the compiler exits non-zero or produces no executable.
    """

    resolved_source = source_path.resolve()
    if not resolved_source.is_file():
        raise CyDebugBuildError(f"待调试的 Cy 源文件不存在: {resolved_source}")

    target_cache_dir = (
        cache_dir.resolve()
        if cache_dir is not None
        else (resolved_source.parent / ".cache" / "cy-debug")
    )
    target_cache_dir.mkdir(parents=True, exist_ok=True)
    path_digest = hashlib.sha256(str(resolved_source).encode("utf-8")).hexdigest()[:8]
    exe_name = f"{resolved_source.stem}_{path_digest}"
    exe_path = target_cache_dir / exe_name
    manifest_path = Path(f"{exe_path}.cy-debug.json")
    diagnostics_path = Path(f"{exe_path}.cy-diagnostics.json")

    env = dict(os.environ)
    existing_py_path = env.get("PYTHONPATH", "")
    root_str = str(compiler_root)
    env["PYTHONPATH"] = (
        f"{root_str}:{existing_py_path}" if existing_py_path else root_str
    )
    if on_stage is not None:
        # Stage progress is opt-in on the compiler side; see ``StreamProgressCompilerProfiler``.
        env["CY_PROGRESS"] = "1"

    argv = [
        sys.executable,
        "-m",
        "cyc.main",
        "build",
        "-g",
        str(resolved_source),
        "-o",
        str(exe_path),
    ]
    if diagnostics:
        argv.extend(["--diagnostics-json", str(diagnostics_path)])

    output_lines, returncode = _run_compiler(
        argv,
        cwd=resolved_source.parent,
        env=env,
        on_stage=on_stage,
        cancellation=cancellation,
    )

    if cancellation is not None and cancellation.is_cancelled:
        raise CyDebugBuildCancelled(f"已取消编译 {resolved_source.name}", output=output_lines)
    if returncode != 0:
        raise CyDebugBuildError(
            "\n".join(output_lines).strip() or f"编译 {resolved_source.name} 失败",
            output=output_lines,
            diagnostics=(_read_build_diagnostics(diagnostics_path) if diagnostics else ()),
        )
    if not exe_path.is_file():
        raise CyDebugBuildError(f"调试构建未生成可执行文件: {exe_path}", output=output_lines)

    manifest = (
        load_debug_manifest(manifest_path)
        if manifest_path.is_file()
        else LoadedDebugManifest.empty(str(resolved_source))
    )
    return DebugBuildArtifact(
        source_path=resolved_source,
        executable_path=exe_path,
        manifest_path=manifest_path,
        manifest=manifest,
        output_lines=output_lines,
    )


def _run_compiler(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    on_stage: StageCallback | None,
    cancellation: BuildCancellation | None,
) -> tuple[tuple[str, ...], int]:
    """Run the compiler to completion while streaming stage markers to ``on_stage``.

    Args:
        argv: Compiler command line.
        cwd: Working directory for the compiler.
        env: Environment of the compiler process.
        on_stage: Callback for top-level stage names.
        cancellation: Handle that may kill the compiler from another thread.

    Returns:
        The non-marker output lines and the exit code.
    """

    process = subprocess.Popen(
        list(argv),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(cwd),
        env=dict(env),
        start_new_session=os.name != "nt",
    )
    if cancellation is not None:
        cancellation.attach(process)
    output_lines: list[str] = []
    try:
        stdout = process.stdout
        if stdout is None:
            raise RuntimeError("compiler output pipe was not created")
        # Cancelling kills the process group, which closes the pipe and ends this loop.
        for raw_line in stdout:
            line = raw_line.rstrip("\n")
            if line.startswith(PROGRESS_LINE_PREFIX):
                stage = _progress_stage(line)
                if stage is not None and on_stage is not None:
                    on_stage(stage)
                continue
            if line:
                output_lines.append(line)
        returncode = process.wait()
    finally:
        # Never leave a compiler running if reading its output failed.
        if process.poll() is None:
            _kill_process_group(process)
            _ = process.wait()
    return tuple(output_lines), returncode


def _kill_process_group(process: subprocess.Popen[str]) -> None:
    # The compiler runs in its own session, so killing the group also reaps any helper it
    # forked; ``kill()`` alone would only reach the Python front end on POSIX.
    if os.name == "nt":
        process.kill()
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        process.kill()


def _progress_stage(line: str) -> str | None:
    try:
        payload = json.loads(line[len(PROGRESS_LINE_PREFIX) :])
    except json.JSONDecodeError:
        return None
    stage = payload.get("stage")
    return stage if isinstance(stage, str) else None


def _read_build_diagnostics(diagnostics_path: Path) -> tuple[BuildDiagnostic, ...]:
    try:
        payload: object = json.loads(diagnostics_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ()
    if not isinstance(payload, dict):
        return ()
    raw_items = cast(dict[str, object], payload).get("diagnostics")
    if not isinstance(raw_items, list):
        return ()
    return tuple(
        diagnostic
        for raw_item in raw_items
        if (diagnostic := _build_diagnostic(raw_item)) is not None
    )


def _build_diagnostic(raw_item: object) -> BuildDiagnostic | None:
    if not isinstance(raw_item, dict):
        return None
    item = cast(dict[str, object], raw_item)
    path = item.get("path")
    message = item.get("message")
    if not isinstance(path, str) or not isinstance(message, str):
        return None
    line = item.get("line")
    column = item.get("column")
    return BuildDiagnostic(
        path=path,
        line=line if isinstance(line, int) else None,
        column=column if isinstance(column, int) else None,
        message=message,
    )
