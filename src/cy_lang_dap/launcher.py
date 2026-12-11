"""Lightweight integrated-terminal launcher modeled after ``debugpy/launcher``.

Spawned by VS Code's standard DAP ``runInTerminal`` request so the terminal displays a clean
``/usr/bin/env <python> .../cy_lang_dap/launcher.py <token> -- <file.cy>`` command line.
Before handing off control via ``os.execv``, injects ``--stdio ::`` before
``lldb-dap --launch-target`` (three empty entries mean no redirection of
``stdin:stdout:stderr`` per ``lldb-dap``), preserving the native terminal TTY and skipping
the hardcoded ``ESC [ H ESC [ 2 J ESC [ 3 J`` screen-clear branch used when ``--stdio`` is
omitted.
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
    """Return the cross-process temporary launch descriptor path for a session token."""

    safe_token = "".join(ch for ch in token if ch.isalnum() or ch in ("-", "_"))
    base_dir = Path("/tmp") if os.name != "nt" else Path(os.environ.get("TEMP") or ".")
    return base_dir / f"cy-dap-launch-{safe_token}.json"


def inject_no_redirect_stdio_flag(cmd: Sequence[str]) -> list[str]:
    """Inject ``--stdio ::`` before ``--launch-target`` to keep the TTY and skip screen clear.

    ``lldb-dap``'s ``LaunchRunInTerminalTarget`` only writes ``\\033[H\\033[2J\\033[3J`` to
    ``xterm*`` terminals when ``--stdio`` is omitted; ``--stdio`` uses colon-separated
    ``stdin:stdout:stderr``, where empty entries mean no redirection.

    Args:
        cmd: Original command argument sequence from ``lldb-dap``'s ``runInTerminal`` request.

    Returns:
        New argument list with ``--stdio ::`` injected, or a copy if ``--stdio`` is already set.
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
    """Resolve the one-shot launch token and ``execv`` the debug target in the current terminal."""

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
