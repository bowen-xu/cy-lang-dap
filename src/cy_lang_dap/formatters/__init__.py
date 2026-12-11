"""LLDB formatters, exception hooks, and Watch evaluator subpackage for Cy types."""

from __future__ import annotations

from cy_lang_dap.formatters.containers import (
    CyDictSyntheticProvider,
    CyListSyntheticProvider,
    CySetSyntheticProvider,
    CyTupleSyntheticProvider,
    CyVariantSyntheticProvider,
    cy_dict_summary,
    cy_list_summary,
    cy_set_summary,
    cy_str_summary,
    cy_tuple_summary,
    cy_variant_summary,
    cy_vref_summary,
)
from cy_lang_dap.formatters.exceptions_and_watch import (
    configure_session,
    eval_watch_json,
    inspect_exception_json,
    on_cy_throw_hit,
    set_exception_filters,
)
from cy_lang_dap.formatters.lldb_memory import getattr_call

__all__: list[str] = [
    "CyDictSyntheticProvider",
    "CyListSyntheticProvider",
    "CySetSyntheticProvider",
    "CyTupleSyntheticProvider",
    "CyVariantSyntheticProvider",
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
    "register_cy_formatters",
    "set_exception_filters",
]


def register_cy_formatters(debugger: object, module_name: str) -> None:
    """Register and enable all ``cy``-category summaries and synthetic providers on a debugger."""

    m = module_name
    commands = (
        f"type summary add -w cy -F {m}.cy_str_summary cy_str_t",
        f'type summary add -w cy -x -F {m}.cy_list_summary "^cy_list(\\[.*\\])?$"',
        f'type summary add -w cy -x -F {m}.cy_list_summary "^cy_list_storage\\[.*\\]$"',
        f'type synthetic add -w cy -x -l {m}.CyListSyntheticProvider "^cy_list(\\[.*\\])?$"',
        f'type synthetic add -w cy -x -l {m}.CyListSyntheticProvider "^cy_list_storage\\[.*\\]$"',
        f'type summary add -w cy -x -F {m}.cy_dict_summary "^cy_dict(\\[.*\\])?$"',
        f'type summary add -w cy -x -F {m}.cy_dict_summary "^cy_dict_storage\\[.*\\]$"',
        f'type synthetic add -w cy -x -l {m}.CyDictSyntheticProvider "^cy_dict(\\[.*\\])?$"',
        f'type synthetic add -w cy -x -l {m}.CyDictSyntheticProvider "^cy_dict_storage\\[.*\\]$"',
        f'type summary add -w cy -x -F {m}.cy_set_summary "^cy_set(\\[.*\\])?$"',
        f'type summary add -w cy -x -F {m}.cy_set_summary "^cy_set_storage\\[.*\\]$"',
        f'type synthetic add -w cy -x -l {m}.CySetSyntheticProvider "^cy_set(\\[.*\\])?$"',
        f'type synthetic add -w cy -x -l {m}.CySetSyntheticProvider "^cy_set_storage\\[.*\\]$"',
        f'type summary add -w cy -x -F {m}.cy_tuple_summary "^cy_tuple\\[.*\\]$"',
        f'type synthetic add -w cy -x -l {m}.CyTupleSyntheticProvider "^cy_tuple\\[.*\\]$"',
        f'type summary add -w cy -x -F {m}.cy_variant_summary "^cy_variant\\[.*\\]$"',
        f'type synthetic add -w cy -x -l {m}.CyVariantSyntheticProvider "^cy_variant\\[.*\\]$"',
        f'type summary add -w cy -x -F {m}.cy_vref_summary "^cy_vref\\[.*\\]$"',
        "type category enable cy",
    )
    for cmd in commands:
        _ = getattr_call(debugger, "HandleCommand", cmd)
