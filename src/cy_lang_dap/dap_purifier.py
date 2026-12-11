"""Stateless translation layer purifying raw ``lldb-dap`` stack, scope, and variable views."""

from __future__ import annotations

import io
import json
import tokenize
from collections.abc import Mapping, Sequence
from typing import Final, cast

from cy_lang_dap.manifest_loader import (
    LoadedDebugManifest,
    is_hidden_variable_name,
)

__all__: list[str] = [
    "build_debug_console_completions",
    "extract_tagged_json",
    "is_noisy_lldb_console_output",
    "normalize_cy_display_value",
    "purify_scopes_payload",
    "purify_stack_frames_payload",
    "purify_variables_payload",
    "translate_cy_breakpoint_arguments",
    "translate_cy_condition_to_lldb",
]

_LLDB_CONSOLE_NOISE_SUBSTRINGS: Final[tuple[str, ...]] = (
    "To get started with the debug console try",
    "For more information visit https://lldb.llvm.org",
    "Executable binary set to ",
    "Attached to process ",
)

_CY_TO_C_CONDITION_TOKENS: Final[dict[str, str]] = {
    "True": "true",
    "False": "false",
    "None": "0",
    "and": "&&",
    "or": "||",
    "not": "!",
}


def purify_stack_frames_payload(
    *,
    raw_frames: Sequence[object],
    manifest: LoadedDebugManifest,
    requested_start: int,
    requested_levels: int,
) -> tuple[list[dict[str, object]], int, dict[int, str]]:
    """Filter runtime frames, restore readable Cy names, and build ``frame_id -> raw_name``."""

    visible_frames: list[dict[str, object]] = []
    fallback_frame: dict[str, object] | None = None
    recorded_raw_names: dict[int, str] = {}

    for item in raw_frames:
        if not isinstance(item, Mapping):
            continue
        frame = dict(cast(Mapping[str, object], item))
        frame_id = frame.get("id")
        raw_name = str(frame.get("name", ""))
        if isinstance(frame_id, int):
            recorded_raw_names[frame_id] = raw_name

        src = frame.get("source")
        src_path = (
            str(cast(Mapping[str, object], src).get("path", ""))
            if isinstance(src, Mapping)
            else None
        )
        display_name, is_hidden = manifest.classify_frame(raw_name, src_path)
        frame["name"] = display_name
        if fallback_frame is None and src_path and src_path.endswith(".cy"):
            fallback_frame = frame
        if not is_hidden:
            visible_frames.append(frame)

    if not visible_frames and fallback_frame is not None:
        visible_frames.append(fallback_frame)

    sliced = (
        visible_frames[requested_start : requested_start + requested_levels]
        if requested_levels > 0
        else visible_frames[requested_start:]
    )
    return (sliced, len(visible_frames), recorded_raw_names)


def purify_scopes_payload(
    *,
    raw_scopes: Sequence[object],
    frame_id: int,
) -> tuple[list[dict[str, object]], dict[int, tuple[int, bool]]]:
    """Keep only ``Locals`` and ``Globals`` scopes, hiding the CPU ``Registers`` group."""

    clean_scopes: list[dict[str, object]] = []
    recorded_scope_meta: dict[int, tuple[int, bool]] = {}

    for item in raw_scopes:
        if not isinstance(item, Mapping):
            continue
        scope = dict(cast(Mapping[str, object], item))
        name = str(scope.get("name", ""))
        lower = name.lower()
        if "register" in lower:
            continue
        is_global = "global" in lower or "static" in lower
        if not is_global and "local" not in lower and "argument" not in lower:
            continue
        scope["name"] = "Globals" if is_global else "Locals"
        scope["expensive"] = is_global
        var_ref = scope.get("variablesReference")
        if isinstance(var_ref, int) and var_ref > 0:
            recorded_scope_meta[var_ref] = (frame_id, is_global)
        clean_scopes.append(scope)

    return (clean_scopes, recorded_scope_meta)


def purify_variables_payload(
    *,
    raw_vars: Sequence[object],
    manifest: LoadedDebugManifest,
    raw_frame_name: str | None,
    is_top_scope: bool,
    is_global_scope: bool,
) -> list[dict[str, object]]:
    """Filter compiler temporaries and format DWARF types and values as Cy representations."""

    clean_vars: list[dict[str, object]] = []
    for item in raw_vars:
        if not isinstance(item, Mapping):
            continue
        var_entry = dict(cast(Mapping[str, object], item))
        raw_var_name = str(var_entry.get("name", ""))
        if is_top_scope and is_hidden_variable_name(raw_var_name):
            continue

        if is_global_scope:
            stripped_sym = (
                raw_var_name[1:] if raw_var_name.startswith("_") else raw_var_name
            )
            g_meta = (
                manifest.globals_by_symbol.get(raw_var_name)
                or manifest.globals_by_symbol.get(stripped_sym)
                or manifest.globals_by_name.get(raw_var_name)
            )
            if manifest.manifest_path is not None and g_meta is None:
                continue
            if g_meta is not None:
                var_entry["name"] = g_meta.name
                raw_var_name = g_meta.name

        raw_type = str(var_entry.get("type", ""))
        cy_type = manifest.resolve_variable_type(
            raw_frame_name,
            raw_var_name,
            raw_type,
            is_global=is_global_scope,
        )
        var_entry["type"] = cy_type
        raw_val = str(var_entry.get("value", ""))
        var_entry["value"] = normalize_cy_display_value(raw_val, cy_type)
        clean_vars.append(var_entry)

    return clean_vars


def normalize_cy_display_value(raw_value: str, cy_type: str) -> str:
    """Convert low-level C scalar literals or noisy pointer prefixes to clean Cy value text."""

    val = raw_value.strip()
    if cy_type == "bool":
        if val in {"true", "1", "(bool) true"}:
            return "True"
        if val in {"false", "0", "(bool) false"}:
            return "False"
    if cy_type.startswith(("list[", "dict[", "set[")) and val.startswith("0x"):
        space_idx = val.find(" ")
        if space_idx > 0:
            return val[space_idx + 1 :].strip()
    return val


def extract_tagged_json(output: str, prefix: str) -> dict[str, object] | None:
    """Extract a JSON payload marked with a prefix from ``lldb-dap`` REPL output."""

    for line in output.splitlines():
        idx = line.find(prefix)
        if idx >= 0:
            json_part = line[idx + len(prefix) :].strip()
            try:
                parsed = cast(object, json.loads(json_part))
            except json.JSONDecodeError:
                return None
            if isinstance(parsed, dict):
                return cast(dict[str, object], parsed)
    return None


def is_noisy_lldb_console_output(category: str, text: str) -> bool:
    """Return whether an ``output`` event is internal ``lldb-dap`` console noise to suppress."""

    if category != "console":
        return False
    stripped = text.strip()
    if not stripped:
        return True
    if any(marker in stripped for marker in _LLDB_CONSOLE_NOISE_SUBSTRINGS):
        return True
    return stripped.startswith("Process ") and "exited with status = 9" in stripped


def translate_cy_condition_to_lldb(condition: str) -> str:
    """Translate Cy boolean/logical keywords in breakpoint conditions to LLDB C syntax safely."""

    src = condition.strip()
    if not src:
        return src
    out_parts: list[str] = []
    prev_end = (1, 0)
    lines = src.splitlines(keepends=True)
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(src).readline))
    except tokenize.TokenError:
        return src

    for tok in tokens:
        if tok.type in (tokenize.ENDMARKER, tokenize.ENCODING):
            continue
        s_row, s_col = tok.start
        p_row, p_col = prev_end
        if s_row == p_row and s_col > p_col:
            out_parts.append(lines[s_row - 1][p_col:s_col])
        elif s_row > p_row:
            out_parts.append(lines[p_row - 1][p_col:])
            for mid in range(p_row, s_row - 1):
                out_parts.append(lines[mid])
            out_parts.append(lines[s_row - 1][:s_col])

        if tok.type == tokenize.NAME and tok.string in _CY_TO_C_CONDITION_TOKENS:
            replacement = _CY_TO_C_CONDITION_TOKENS[tok.string]
            out_parts.append(f"{replacement} " if replacement == "!" else replacement)
        else:
            out_parts.append(tok.string)
        prev_end = tok.end

    return "".join(out_parts).strip()


def translate_cy_breakpoint_arguments(arguments: Mapping[str, object]) -> dict[str, object]:
    """Clone ``setBreakpoints`` args and translate each breakpoint's Cy condition expression."""

    patched = dict(arguments)
    raw_bps = arguments.get("breakpoints")
    if not isinstance(raw_bps, list):
        return patched
    converted_bps: list[object] = []
    for item in raw_bps:
        if not isinstance(item, Mapping):
            converted_bps.append(item)
            continue
        bp_dict = dict(cast(Mapping[str, object], item))
        cond = bp_dict.get("condition")
        if isinstance(cond, str) and cond.strip():
            bp_dict["condition"] = translate_cy_condition_to_lldb(cond)
        converted_bps.append(bp_dict)
    patched["breakpoints"] = converted_bps
    return patched


def build_debug_console_completions(
    *,
    manifest: LoadedDebugManifest,
    prefix_text: str,
) -> list[dict[str, object]]:
    """Provide lightweight Debug Console completions for visible variables and builtin keywords."""

    needle = prefix_text.strip()
    candidates: set[str] = {"True", "False", "None", "len"}
    candidates.update(manifest.globals_by_name.keys())
    for fn_meta in manifest.functions_by_abi.values():
        if not fn_meta.is_internal:
            candidates.update(fn_meta.locals.keys())
            candidates.update(fn_meta.params)

    items: list[dict[str, object]] = []
    for name in sorted(candidates):
        if is_hidden_variable_name(name):
            continue
        if needle and not name.startswith(needle):
            continue
        items.append(
            {
                "label": name,
                "type": "function" if name == "len" else "variable",
            }
        )
    return items
