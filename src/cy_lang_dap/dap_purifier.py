"""负责将 ``lldb-dap`` 原始调用栈、作用域与变量条目净化为纯正 Cy 调试视图的无状态转换层。"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import cast

from cy_lang_dap.manifest_loader import (
    LoadedDebugManifest,
    is_hidden_variable_name,
)

__all__: list[str] = [
    "extract_tagged_json",
    "normalize_cy_display_value",
    "purify_scopes_payload",
    "purify_stack_frames_payload",
    "purify_variables_payload",
]


def purify_stack_frames_payload(
    *,
    raw_frames: Sequence[object],
    manifest: LoadedDebugManifest,
    requested_start: int,
    requested_levels: int,
) -> tuple[list[dict[str, object]], int, dict[int, str]]:
    """过滤底层运行时栈帧并还原 Cy 可读函数名，同时提取 ``frame_id -> raw_name`` 映射。"""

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
    """仅保留 ``Locals`` 与 ``Globals`` 两个干净作用域，隐藏 CPU ``Registers`` 组。"""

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
    """过滤编译器合成临时变量，并将 DWARF 类型与布尔/指针展示格式转换为纯正 Cy 表示。"""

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
    """将底层 C 标量字面量或冗余指针头部转换为干净的 Cy 值文本。"""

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
    """从 ``lldb-dap`` REPL 执行输出中提取指定前缀标记的 JSON 载荷。"""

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
