"""Cy 调试适配器（DAP）命令行启动入口。"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from cy_lang_dap.server import ADAPTER_NAME, ADAPTER_VERSION, CyDebugAdapterServer


def build_arg_parser() -> argparse.ArgumentParser:
    """构建调试适配器命令行参数解析器。

    Returns:
        配置完成的命令行参数解析器。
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
    """解析参数并启动标准输入输出 DAP 消息循环。

    Args:
        argv: 可选的命令行参数序列。

    Returns:
        进程退出状态码。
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
