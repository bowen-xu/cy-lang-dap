"""对标 ``debugpy/launcher`` 的轻量集成终端启动器。

由 VS Code 标准 DAP ``runInTerminal`` 拉起，使终端展示清晰的
``/usr/bin/env <python> .../cy_lang_dap/launcher.py <token> -- <file.cy>`` 命令行。
在 ``os.execv`` 移交控制权前，向 ``lldb-dap --launch-target`` 注入公开参数 ``--stdio ::``
（三个空条目按 ``lldb-dap`` 规范表示不重定向 ``stdin:stdout:stderr``），从而保持 100% 原生终端 TTY，
并原生跳过未传 ``--stdio`` 时硬编码的 ``ESC [ H ESC [ 2 J ESC [ 3 J`` 清屏分支。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final, cast

__all__: list[str] = [
    "LLDB_CLEAR_SEQUENCE",
    "inject_no_redirect_stdio_flag",
    "launch_spec_path_for_token",
    "main",
]

LLDB_CLEAR_SEQUENCE: Final[bytes] = b"\x1b[H\x1b[2J\x1b[3J"


def launch_spec_path_for_token(token: str) -> Path:
    """根据单次会话令牌返回跨进程一致的临时启动描述文件路径。"""

    safe_token = "".join(ch for ch in token if ch.isalnum() or ch in ("-", "_"))
    base_dir = Path("/tmp") if os.name != "nt" else Path(os.environ.get("TEMP") or ".")
    return base_dir / f"cy-dap-launch-{safe_token}.json"


def inject_no_redirect_stdio_flag(cmd: Sequence[str]) -> list[str]:
    """在 ``--launch-target`` 前注入 ``--stdio ::`` 以保持原终端 TTY 并抑制硬编码清屏。

    ``lldb-dap`` 的 ``LaunchRunInTerminalTarget`` 仅在未指定 ``--stdio`` 时才会向 ``xterm*``
    终端写入 ``\\033[H\\033[2J\\033[3J``；而 ``--stdio`` 以冒号分隔 ``stdin:stdout:stderr``，
    空字符串条目在 ``lldb-dap`` 规范中明确定义为“不做重定向”。

    Args:
        cmd: ``lldb-dap`` 在 ``runInTerminal`` 请求中给出的原始命令参数序列。

    Returns:
        注入 ``--stdio ::`` 后的新命令参数列表；若原本已显式包含 ``--stdio`` 则原样返回副本。
    """

    patched = list(cmd)
    if "--launch-target" not in patched:
        return patched
    launch_idx = patched.index("--launch-target")
    prefix = patched[:launch_idx]
    if "--stdio" in prefix or any(arg.startswith("--stdio=") for arg in prefix):
        return patched
    patched[launch_idx:launch_idx] = ["--stdio", "::"]
    return patched


def main(argv: list[str] | None = None) -> int:
    """解析单次启动令牌并在当前终端原地 ``execv`` 调试目标。"""

    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        _ = sys.stderr.write("cy_lang_dap.launcher: missing launch token\n")
        return 2

    token = args[0]
    spec_path = launch_spec_path_for_token(token)
    try:
        raw_text = spec_path.read_text(encoding="utf-8")
    except OSError as err:
        _ = sys.stderr.write(f"cy_lang_dap.launcher: failed to read launch spec: {err}\n")
        return 2
    finally:
        try:
            spec_path.unlink(missing_ok=True)
        except OSError:
            pass

    try:
        payload = cast(dict[str, object], json.loads(raw_text))
        raw_cmd = payload.get("cmd")
        if not isinstance(raw_cmd, list) or not raw_cmd:
            raise ValueError("empty cmd")
        cmd = inject_no_redirect_stdio_flag([str(item) for item in raw_cmd])
        raw_env = payload.get("env")
        if isinstance(raw_env, dict):
            for key, val in cast(dict[object, object], raw_env).items():
                if val is not None:
                    os.environ[str(key)] = str(val)
    except (ValueError, TypeError) as err:
        _ = sys.stderr.write(f"cy_lang_dap.launcher: malformed launch spec: {err}\n")
        return 2

    if os.name == "nt":
        return subprocess.call(cmd)

    os.execv(cmd[0], cmd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
