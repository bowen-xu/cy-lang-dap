"""Public package exports for the Cy Debug Adapter (DAP)."""

from __future__ import annotations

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
