"""Locate ``lldb-dap`` and ``cyc`` and perform automatic ``-g`` debug builds on ``launch``."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from cy_lang_dap.manifest_loader import LoadedDebugManifest, load_debug_manifest

__all__: list[str] = [
    "CyDebugBuildError",
    "DebugBuildArtifact",
    "build_cy_debug_target",
    "discover_compiler_root",
    "discover_lldb_dap",
]


class CyDebugBuildError(Exception):
    """Raised when automatic ``.cy`` debug compilation fails before launch."""


@dataclass(frozen=True, slots=True)
class DebugBuildArtifact:
    """Hold the executable and sidecar manifest produced by a ``-g`` debug build."""

    source_path: Path
    executable_path: Path
    manifest_path: Path
    manifest: LoadedDebugManifest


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
) -> DebugBuildArtifact:
    """Run ``build -g`` on the given ``.cy`` source to emit DWARF and a sidecar manifest."""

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

    env = dict(os.environ)
    existing_py_path = env.get("PYTHONPATH", "")
    root_str = str(compiler_root)
    env["PYTHONPATH"] = (
        f"{root_str}:{existing_py_path}" if existing_py_path else root_str
    )

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "cyc.main",
            "build",
            "-g",
            str(resolved_source),
            "-o",
            str(exe_path),
        ],
        capture_output=True,
        text=True,
        cwd=str(resolved_source.parent),
        env=env,
        check=False,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise CyDebugBuildError(detail or f"编译 {resolved_source.name} 失败")

    if not exe_path.is_file():
        raise CyDebugBuildError(f"调试构建未生成可执行文件: {exe_path}")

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
    )
