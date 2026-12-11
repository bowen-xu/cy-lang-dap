"""CLI entry point for the Cy Debug Adapter (DAP)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from cy_lang_dap.server import ADAPTER_NAME, ADAPTER_VERSION, CyDebugAdapterServer


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the debug adapter.

    Returns:
        Configured argument parser.
    """
    parser = argparse.ArgumentParser(prog=ADAPTER_NAME, description="Cy Debug Adapter")
    _ = parser.add_argument(
        "--stdio",
        action="store_true",
        default=True,
        help="通过标准输入输出运行 DAP 服务（默认）。",
    )
    _ = parser.add_argument(
        "--compiler-root",
        type=Path,
        default=None,
        help="指定 Cy 编译器仓库根目录路径。",
    )
    _ = parser.add_argument(
        "--lldb-dap-path",
        type=Path,
        default=None,
        help="指定幕后 lldb-dap 可执行文件路径。",
    )
    _ = parser.add_argument(
        "--version",
        action="version",
        version=f"{ADAPTER_NAME} {ADAPTER_VERSION}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments and start the stdio DAP message loop.

    Args:
        argv: Optional sequence of CLI arguments.

    Returns:
        Process exit status code.
    """
    args = build_arg_parser().parse_args(argv)
    server = CyDebugAdapterServer(
        compiler_root=args.compiler_root,
        lldb_dap_path=args.lldb_dap_path,
    )
    server.serve_streams(sys.stdin.buffer, sys.stdout.buffer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
