"""Formatter facade imported by ``lldb-dap`` scripts (delegating to ``formatters``)."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_ROOT = str(Path(__file__).resolve().parents[1])
if _SRC_ROOT not in sys.path:
    sys.path.insert(0, _SRC_ROOT)

from cy_lang_dap.formatters import (  # noqa: E402
    CyDictSyntheticProvider,
    CyListSyntheticProvider,
    CySetSyntheticProvider,
    CyTupleSyntheticProvider,
    CyVariantSyntheticProvider,
    configure_session,
    cy_dict_summary,
    cy_list_summary,
    cy_set_summary,
    cy_str_summary,
    cy_tuple_summary,
    cy_variant_summary,
    cy_vref_summary,
    eval_watch_json,
    inspect_exception_json,
    on_cy_throw_hit,
    register_cy_formatters,
    set_exception_filters,
)

__all__: list[str] = [
    "CyDictSyntheticProvider",
    "CyListSyntheticProvider",
    "CySetSyntheticProvider",
    "CyTupleSyntheticProvider",
    "CyVariantSyntheticProvider",
    "__lldb_init_module",
    "configure_session",
    "cy_dict_summary",
    "cy_list_summary",
    "cy_set_summary",
    "cy_str_summary",
    "cy_tuple_summary",
    "cy_variant_summary",
    "cy_vref_summary",
    "eval_watch_json",
    "inspect_exception_json",
    "on_cy_throw_hit",
    "set_exception_filters",
]


def __lldb_init_module(debugger: object, _internal_dict: object) -> None:
    """Register and enable all Cy type summaries and synthetic children when loaded by LLDB."""

    register_cy_formatters(debugger, __name__)
