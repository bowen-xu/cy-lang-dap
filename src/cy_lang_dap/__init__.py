"""Public package exports for the Cy Debug Adapter (DAP).

Exports are resolved lazily via PEP 562 ``__getattr__`` so that importing
``cy_lang_dap.lldb_formatters`` inside LLDB's embedded Python (which may be
Python 3.9 on macOS Xcode/CLT) does not eagerly load Python 3.14-only DAP
server modules such as ``manifest_loader`` or ``compiler_driver``.
"""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cy_lang_dap.compiler_driver import (
        CyDebugBuildError,
        DebugBuildArtifact,
        build_cy_debug_target,
        discover_compiler_root,
        discover_lldb_dap,
    )
    from cy_lang_dap.manifest_loader import (
        ClassDebugMeta,
        FieldDebugMeta,
        FunctionDebugMeta,
        GlobalDebugMeta,
        LoadedDebugManifest,
        clean_dwarf_type_to_cy,
        is_hidden_runtime_symbol,
        is_hidden_variable_name,
        load_debug_manifest,
    )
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
    "ClassDebugMeta",
    "CyDebugAdapterServer",
    "CyDebugBuildError",
    "DapProtocolError",
    "DebugBuildArtifact",
    "FieldDebugMeta",
    "FunctionDebugMeta",
    "GlobalDebugMeta",
    "LoadedDebugManifest",
    "build_cy_debug_target",
    "clean_dwarf_type_to_cy",
    "default_cy_dap_capabilities",
    "discover_compiler_root",
    "discover_lldb_dap",
    "encode_dap_message",
    "is_hidden_runtime_symbol",
    "is_hidden_variable_name",
    "load_debug_manifest",
    "read_dap_message",
    "write_dap_message",
]

_EXPORT_MODULES: dict[str, str] = {
    "CyDebugBuildError": "cy_lang_dap.compiler_driver",
    "DebugBuildArtifact": "cy_lang_dap.compiler_driver",
    "build_cy_debug_target": "cy_lang_dap.compiler_driver",
    "discover_compiler_root": "cy_lang_dap.compiler_driver",
    "discover_lldb_dap": "cy_lang_dap.compiler_driver",
    "ClassDebugMeta": "cy_lang_dap.manifest_loader",
    "FieldDebugMeta": "cy_lang_dap.manifest_loader",
    "FunctionDebugMeta": "cy_lang_dap.manifest_loader",
    "GlobalDebugMeta": "cy_lang_dap.manifest_loader",
    "LoadedDebugManifest": "cy_lang_dap.manifest_loader",
    "clean_dwarf_type_to_cy": "cy_lang_dap.manifest_loader",
    "is_hidden_runtime_symbol": "cy_lang_dap.manifest_loader",
    "is_hidden_variable_name": "cy_lang_dap.manifest_loader",
    "load_debug_manifest": "cy_lang_dap.manifest_loader",
    "ADAPTER_NAME": "cy_lang_dap.server",
    "ADAPTER_VERSION": "cy_lang_dap.server",
    "CyDebugAdapterServer": "cy_lang_dap.server",
    "default_cy_dap_capabilities": "cy_lang_dap.server",
    "DapProtocolError": "cy_lang_dap.transport",
    "encode_dap_message": "cy_lang_dap.transport",
    "read_dap_message": "cy_lang_dap.transport",
    "write_dap_message": "cy_lang_dap.transport",
}


def __getattr__(name: str) -> object:
    """Lazily resolve public DAP exports on first attribute access."""

    module_name = _EXPORT_MODULES.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = import_module(module_name)
    value: object = getattr(module, name)
    globals()[name] = value
    return value
