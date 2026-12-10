"""Cy 调试适配器（DAP）公共包入口。"""

from __future__ import annotations

from cy_lang_dap.server import (
    ADAPTER_NAME,
    ADAPTER_VERSION,
    CyDebugAdapterServer,
    default_cy_dap_capabilities,
)
from cy_lang_dap.transport import (
    DapProtocolError,
    encode_dap_message,
    read_dap_message,
    write_dap_message,
)

__all__: list[str] = [
    "ADAPTER_NAME",
    "ADAPTER_VERSION",
    "CyDebugAdapterServer",
    "DapProtocolError",
    "default_cy_dap_capabilities",
    "encode_dap_message",
    "read_dap_message",
    "write_dap_message",
]
