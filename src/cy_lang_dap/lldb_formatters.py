"""由幕后 ``lldb-dap`` 加载的 Cy 原生内存格式化器、异常探针与安全 Watch 求值器。"""

from __future__ import annotations

import ast
import json
import struct
from collections.abc import Mapping
from pathlib import Path
from typing import cast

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

try:
    import lldb as _lldb_mod  # pyright: ignore[reportMissingImports]
except ImportError:
    _lldb_mod = None

_LLDB: object | None = _lldb_mod

_MAX_PREVIEW_ITEMS = 8
_MAX_SYNTHETIC_CHILDREN = 100
_MAX_STR_BYTES = 4096
_MAX_HASH_CAP = 65536

_SESSION_STATE: dict[str, object] = {
    "manifest": {},
    "exceptions": {},
    "globals_by_name": {},
    "variants": {},
    "break_on_raised": False,
    "break_on_uncaught": True,
    "throw_bp_id": 0,
    "terminate_bp_ids": [],
    "last_exception": None,
}


def _getattr_call(target: object, method_name: str, *args: object) -> object:
    fn = getattr(target, method_name, None)  # noqa: B009
    if callable(fn):
        return fn(*args)
    return None


def _new_sb_error() -> object:
    if _LLDB is None:
        return None
    return _getattr_call(_LLDB, "SBError")


def _read_process_bytes(process: object, address: int, size: int) -> bytes | None:
    if address <= 0 or size < 0:
        return None
    if size == 0:
        return b""
    err = _new_sb_error()
    data = _getattr_call(process, "ReadMemory", address, size, err)
    ok = bool(_getattr_call(err, "Success")) if err is not None else False
    if ok and isinstance(data, (bytes, bytearray)):
        return bytes(data)
    return None


def _deref_if_pointer(valobj: object) -> object:
    non_synth = _getattr_call(valobj, "GetNonSyntheticValue") or valobj
    vtype = _getattr_call(non_synth, "GetType")
    if bool(_getattr_call(vtype, "IsPointerType")):
        addr = _int_from(_getattr_call(non_synth, "GetValueAsUnsigned"), 0)
        if addr == 0:
            return non_synth
        deref = _getattr_call(non_synth, "Dereference")
        if deref is not None:
            return _getattr_call(deref, "GetNonSyntheticValue") or deref
    return non_synth


def _int_from(raw: object, default: int = 0) -> int:
    if isinstance(raw, int):
        return raw
    return default


def _child_signed(struct_val: object, name: str, default: int = -1) -> int:
    child = _getattr_call(struct_val, "GetChildMemberWithName", name)
    if child is None or not bool(_getattr_call(child, "IsValid")):
        return default
    raw = _getattr_call(child, "GetValueAsSigned", default)
    return raw if isinstance(raw, int) else default


def _child_unsigned(struct_val: object, name: str, default: int = 0) -> int:
    child = _getattr_call(struct_val, "GetChildMemberWithName", name)
    if child is None or not bool(_getattr_call(child, "IsValid")):
        return default
    raw = _getattr_call(child, "GetValueAsUnsigned", default)
    return raw if isinstance(raw, int) else default


def _process_of(valobj: object) -> object | None:
    return _getattr_call(valobj, "GetProcess")


def _target_of(valobj: object) -> object | None:
    return _getattr_call(valobj, "GetTarget")


def _decode_cy_str_from_valobj(valobj: object) -> str | None:
    base = _deref_if_pointer(valobj)
    ptr = _child_unsigned(base, "ptr", 0)
    length = _child_signed(base, "len", -1)
    if length == 0:
        return ""
    if length < 0 or length > 1_000_000 or ptr == 0:
        return None
    proc = _process_of(base)
    if proc is None:
        return None
    read_len = min(length, _MAX_STR_BYTES)
    raw = _read_process_bytes(proc, ptr, read_len)
    if raw is None:
        return None
    text = raw.decode("utf-8", errors="replace")
    if length > read_len:
        text += "..."
    return text


def _format_sbvalue_inline(valobj: object, depth: int = 0) -> str:
    if valobj is None or not bool(_getattr_call(valobj, "IsValid")):
        return "<invalid>"
    if depth > 3:
        return "..."
    vtype = _getattr_call(valobj, "GetType")
    type_name = str(_getattr_call(vtype, "GetName") or "").strip()

    if type_name in {"cy_str_t", "struct cy_str_t", "const cy_str_t"}:
        decoded = _decode_cy_str_from_valobj(valobj)
        return repr(decoded) if decoded is not None else "<uninitialized str>"
    if type_name in {"bool", "_Bool"}:
        uval = _int_from(_getattr_call(valobj, "GetValueAsUnsigned", 0))
        return "True" if (uval & 1) else "False"
    if type_name.startswith("cy_list"):
        return cy_list_summary(valobj, None)
    if type_name.startswith("cy_dict"):
        return cy_dict_summary(valobj, None)
    if type_name.startswith("cy_set"):
        return cy_set_summary(valobj, None)
    if type_name.startswith("cy_tuple"):
        return cy_tuple_summary(valobj, None)
    if type_name.startswith("cy_variant"):
        return cy_variant_summary(valobj, None)

    summary = _getattr_call(valobj, "GetSummary")
    if isinstance(summary, str) and summary:
        return summary
    val_str = _getattr_call(valobj, "GetValue")
    if isinstance(val_str, str) and val_str:
        if bool(_getattr_call(vtype, "IsPointerType")):
            addr = _int_from(_getattr_call(valobj, "GetValueAsUnsigned", 0))
            if addr != 0:
                deref = _getattr_call(valobj, "Dereference")
                if deref is not None and bool(_getattr_call(deref, "IsValid")):
                    return _format_sbvalue_inline(deref, depth + 1)
        return val_str

    # 复合 class 实例：按字段渲染 Point(x=7, y=14) 风格摘要。
    num_children = _int_from(
        _getattr_call(_getattr_call(valobj, "GetNonSyntheticValue") or valobj, "GetNumChildren"),
        0,
    )
    if num_children > 0:
        base = _getattr_call(valobj, "GetNonSyntheticValue") or valobj
        parts: list[str] = []
        for idx in range(min(num_children, _MAX_PREVIEW_ITEMS)):
            ch = _getattr_call(base, "GetChildAtIndex", idx)
            ch_name = str(_getattr_call(ch, "GetName") or f"_{idx}")
            parts.append(f"{ch_name}={_format_sbvalue_inline(ch, depth + 1)}")
        if num_children > _MAX_PREVIEW_ITEMS:
            parts.append("...")
        short_cls = type_name.rstrip("*").strip()
        return f"{short_cls}({', '.join(parts)})"
    return f"<{type_name or 'value'}>"


def cy_str_summary(valobj: object, _internal_dict: object) -> str:
    """将 ``cy_str_t { ptr, len }`` 格式化为带引号的 UTF-8 字符串字面量。"""

    decoded = _decode_cy_str_from_valobj(valobj)
    if decoded is None:
        return "<uninitialized str>"
    return repr(decoded)


def _list_active_elements(valobj: object, limit: int) -> tuple[int, list[object]] | None:
    non_synth = _getattr_call(valobj, "GetNonSyntheticValue") or valobj
    vtype = _getattr_call(non_synth, "GetType")
    if bool(_getattr_call(vtype, "IsPointerType")):
        if _int_from(_getattr_call(non_synth, "GetValueAsUnsigned", 0)) == 0:
            return (0, [])
    base = _deref_if_pointer(non_synth)
    length = _child_signed(base, "len", -1)
    cap = _child_signed(base, "cap", -1)
    elem_size = _child_signed(base, "elem_size", -1)
    data_child = _getattr_call(base, "GetChildMemberWithName", "data")
    data_addr = _int_from(_getattr_call(data_child, "GetValueAsUnsigned", 0))
    states_addr = _child_unsigned(base, "elem_states", 0)
    if length < 0 or cap < length or cap > 1_000_000:
        return None
    if length == 0:
        return (0, [])
    if data_addr == 0 or elem_size <= 0 or elem_size > 65536 or data_child is None:
        return None

    elem_type = _getattr_call(_getattr_call(data_child, "GetType"), "GetPointeeType")
    if elem_type is None or not bool(_getattr_call(elem_type, "IsValid")):
        return None

    proc = _process_of(base)
    count = min(length, limit)
    states = (
        _read_process_bytes(proc, states_addr, count)
        if (proc is not None and states_addr != 0)
        else None
    )
    items: list[object] = []
    for idx in range(count):
        if states is not None and idx < len(states) and states[idx] == 0:
            continue
        item = _getattr_call(
            base,
            "CreateValueFromAddress",
            f"[{idx}]",
            data_addr + idx * elem_size,
            elem_type,
        )
        if item is not None:
            items.append(item)
    return (length, items)


def cy_list_summary(valobj: object, _internal_dict: object) -> str:
    """将 ``cy_list[T]`` 格式化为 ``[v0, v1, ...]`` 预览摘要。"""

    parsed = _list_active_elements(valobj, _MAX_PREVIEW_ITEMS)
    if parsed is None:
        return "<uninitialized list>"
    total_len, items = parsed
    rendered = [_format_sbvalue_inline(item, 1) for item in items]
    if total_len > len(items):
        rendered.append(f"... ({total_len} items)")
    return f"[{', '.join(rendered)}]"


class CyListSyntheticProvider:
    """为 ``cy_list[T]`` 提供 ``[0]``, ``[1]``, ... 树状子节点展开。"""

    valobj: object
    _items: list[object]

    def __init__(self, valobj: object, _internal_dict: object) -> None:
        self.valobj = valobj
        self._items = []

    def update(self) -> bool:
        parsed = _list_active_elements(self.valobj, _MAX_SYNTHETIC_CHILDREN)
        self._items = [] if parsed is None else parsed[1]
        return False

    def num_children(self) -> int:
        return len(self._items)

    def get_child_index(self, name: str) -> int:
        for idx, item in enumerate(self._items):
            if str(_getattr_call(item, "GetName") or "") == name:
                return idx
        return -1

    def get_child_at_index(self, index: int) -> object | None:
        if 0 <= index < len(self._items):
            return self._items[index]
        return None

    def has_children(self) -> bool:
        return bool(self._items)


def _dict_active_entries(
    valobj: object, limit: int
) -> tuple[int, list[tuple[object, object]]] | None:
    non_synth = _getattr_call(valobj, "GetNonSyntheticValue") or valobj
    vtype = _getattr_call(non_synth, "GetType")
    if bool(_getattr_call(vtype, "IsPointerType")):
        if _int_from(_getattr_call(non_synth, "GetValueAsUnsigned", 0)) == 0:
            return (0, [])
    base = _deref_if_pointer(non_synth)
    length = _child_signed(base, "len", -1)
    cap = _child_signed(base, "cap", -1)
    key_size = _child_signed(base, "key_size", -1)
    val_size = _child_signed(base, "value_size", -1)
    keys_child = _getattr_call(base, "GetChildMemberWithName", "keys")
    vals_child = _getattr_call(base, "GetChildMemberWithName", "values")
    keys_addr = _int_from(_getattr_call(keys_child, "GetValueAsUnsigned", 0))
    vals_addr = _int_from(_getattr_call(vals_child, "GetValueAsUnsigned", 0))
    states_addr = _child_unsigned(base, "states", 0)

    if length < 0 or cap < 0 or cap > _MAX_HASH_CAP:
        return None
    if length == 0 or cap == 0:
        return (0, [])
    if (
        keys_addr == 0
        or vals_addr == 0
        or states_addr == 0
        or key_size <= 0
        or val_size <= 0
        or keys_child is None
        or vals_child is None
    ):
        return None

    key_type = _getattr_call(_getattr_call(keys_child, "GetType"), "GetPointeeType")
    val_type = _getattr_call(_getattr_call(vals_child, "GetType"), "GetPointeeType")
    proc = _process_of(base)
    if key_type is None or val_type is None or proc is None:
        return None
    states = _read_process_bytes(proc, states_addr, cap)
    if states is None:
        return None

    pairs: list[tuple[object, object]] = []
    for slot in range(cap):
        if states[slot] != 1:
            continue
        k_val = _getattr_call(
            base,
            "CreateValueFromAddress",
            f"key_{slot}",
            keys_addr + slot * key_size,
            key_type,
        )
        k_label = _format_sbvalue_inline(k_val, 1) if k_val is not None else str(slot)
        v_val = _getattr_call(
            base,
            "CreateValueFromAddress",
            f"[{k_label}]",
            vals_addr + slot * val_size,
            val_type,
        )
        if k_val is not None and v_val is not None:
            pairs.append((k_val, v_val))
            if len(pairs) >= limit:
                break
    return (length, pairs)


def cy_dict_summary(valobj: object, _internal_dict: object) -> str:
    """将 ``cy_dict[K, V]`` 格式化为 ``{k: v, ...}`` 预览摘要。"""

    parsed = _dict_active_entries(valobj, _MAX_PREVIEW_ITEMS)
    if parsed is None:
        return "<uninitialized dict>"
    total_len, pairs = parsed
    rendered = [
        f"{_format_sbvalue_inline(k, 1)}: {_format_sbvalue_inline(v, 1)}"
        for k, v in pairs
    ]
    if total_len > len(pairs):
        rendered.append(f"... ({total_len} entries)")
    return "{" + ", ".join(rendered) + "}"


class CyDictSyntheticProvider:
    """为 ``cy_dict[K, V]`` 暴露有效槽位的 ``[key] -> value`` 子节点。"""

    valobj: object
    _values: list[object]

    def __init__(self, valobj: object, _internal_dict: object) -> None:
        self.valobj = valobj
        self._values = []

    def update(self) -> bool:
        parsed = _dict_active_entries(self.valobj, _MAX_SYNTHETIC_CHILDREN)
        self._values = [] if parsed is None else [v for _, v in parsed[1]]
        return False

    def num_children(self) -> int:
        return len(self._values)

    def get_child_index(self, name: str) -> int:
        for idx, item in enumerate(self._values):
            if str(_getattr_call(item, "GetName") or "") == name:
                return idx
        return -1

    def get_child_at_index(self, index: int) -> object | None:
        if 0 <= index < len(self._values):
            return self._values[index]
        return None

    def has_children(self) -> bool:
        return bool(self._values)


def _set_active_elements(valobj: object, limit: int) -> tuple[int, list[object]] | None:
    non_synth = _getattr_call(valobj, "GetNonSyntheticValue") or valobj
    vtype = _getattr_call(non_synth, "GetType")
    if bool(_getattr_call(vtype, "IsPointerType")):
        if _int_from(_getattr_call(non_synth, "GetValueAsUnsigned", 0)) == 0:
            return (0, [])
    base = _deref_if_pointer(non_synth)
    length = _child_signed(base, "len", -1)
    cap = _child_signed(base, "cap", -1)
    elem_size = _child_signed(base, "elem_size", -1)
    elems_child = _getattr_call(base, "GetChildMemberWithName", "elems")
    elems_addr = _int_from(_getattr_call(elems_child, "GetValueAsUnsigned", 0))
    states_addr = _child_unsigned(base, "states", 0)
    if length < 0 or cap < 0 or cap > _MAX_HASH_CAP:
        return None
    if length == 0 or cap == 0:
        return (0, [])
    if elems_addr == 0 or states_addr == 0 or elem_size <= 0 or elems_child is None:
        return None
    elem_type = _getattr_call(_getattr_call(elems_child, "GetType"), "GetPointeeType")
    proc = _process_of(base)
    if elem_type is None or proc is None:
        return None
    states = _read_process_bytes(proc, states_addr, cap)
    if states is None:
        return None

    items: list[object] = []
    for slot in range(cap):
        if states[slot] != 1:
            continue
        item = _getattr_call(
            base,
            "CreateValueFromAddress",
            f"[{len(items)}]",
            elems_addr + slot * elem_size,
            elem_type,
        )
        if item is not None:
            items.append(item)
            if len(items) >= limit:
                break
    return (length, items)


def cy_set_summary(valobj: object, _internal_dict: object) -> str:
    """将 ``cy_set[T]`` 格式化为 ``{v0, v1, ...}`` 预览摘要。"""

    parsed = _set_active_elements(valobj, _MAX_PREVIEW_ITEMS)
    if parsed is None:
        return "<uninitialized set>"
    total_len, items = parsed
    if total_len == 0:
        return "set()"
    rendered = [_format_sbvalue_inline(item, 1) for item in items]
    if total_len > len(items):
        rendered.append(f"... ({total_len} items)")
    return "{" + ", ".join(rendered) + "}"


class CySetSyntheticProvider:
    """为 ``cy_set[T]`` 暴露有效元素子节点。"""

    valobj: object
    _items: list[object]

    def __init__(self, valobj: object, _internal_dict: object) -> None:
        self.valobj = valobj
        self._items = []

    def update(self) -> bool:
        parsed = _set_active_elements(self.valobj, _MAX_SYNTHETIC_CHILDREN)
        self._items = [] if parsed is None else parsed[1]
        return False

    def num_children(self) -> int:
        return len(self._items)

    def get_child_index(self, name: str) -> int:
        for idx, item in enumerate(self._items):
            if str(_getattr_call(item, "GetName") or "") == name:
                return idx
        return -1

    def get_child_at_index(self, index: int) -> object | None:
        if 0 <= index < len(self._items):
            return self._items[index]
        return None

    def has_children(self) -> bool:
        return bool(self._items)


def cy_tuple_summary(valobj: object, _internal_dict: object) -> str:
    """将 ``cy_tuple[...]`` 格式化为 ``(v0, v1, ...)`` 预览摘要。"""

    base = _getattr_call(valobj, "GetNonSyntheticValue") or valobj
    count = _int_from(_getattr_call(base, "GetNumChildren"), 0)
    parts = [
        _format_sbvalue_inline(_getattr_call(base, "GetChildAtIndex", idx), 1)
        for idx in range(min(count, _MAX_PREVIEW_ITEMS))
    ]
    if count == 1:
        return f"({parts[0]},)"
    if count > _MAX_PREVIEW_ITEMS:
        parts.append("...")
    return f"({', '.join(parts)})"


class CyTupleSyntheticProvider:
    """将 ``cy_tuple`` 的 ``_0, _1`` 成员重命名为 ``[0], [1]`` 子节点。"""

    valobj: object
    _children: list[object]

    def __init__(self, valobj: object, _internal_dict: object) -> None:
        self.valobj = valobj
        self._children = []

    def update(self) -> bool:
        base = _getattr_call(self.valobj, "GetNonSyntheticValue") or self.valobj
        count = _int_from(_getattr_call(base, "GetNumChildren"), 0)
        items: list[object] = []
        for idx in range(min(count, _MAX_SYNTHETIC_CHILDREN)):
            child = _getattr_call(base, "GetChildAtIndex", idx)
            if child is None:
                continue
            addr = _int_from(_getattr_call(child, "GetLoadAddress"), 0)
            ctype = _getattr_call(child, "GetType")
            renamed = (
                _getattr_call(base, "CreateValueFromAddress", f"[{idx}]", addr, ctype)
                if addr > 0 and ctype is not None
                else child
            )
            items.append(renamed or child)
        self._children = items
        return False

    def num_children(self) -> int:
        return len(self._children)

    def get_child_index(self, name: str) -> int:
        for idx in range(len(self._children)):
            if f"[{idx}]" == name:
                return idx
        return -1

    def get_child_at_index(self, index: int) -> object | None:
        if 0 <= index < len(self._children):
            return self._children[index]
        return None

    def has_children(self) -> bool:
        return bool(self._children)


def _split_top_level_pipes(inner: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(inner):
        if ch in "[(":
            depth += 1
        elif ch in "])":
            depth = max(0, depth - 1)
        elif ch == "|" and depth == 0:
            parts.append(inner[start:idx].strip())
            start = idx + 1
    tail = inner[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _resolve_cy_type_to_sbtype(target: object, cy_type: str) -> object | None:
    if _LLDB is None or target is None:
        return None
    basic_map: dict[str, str] = {
        "int64": "eBasicTypeLongLong",
        "int32": "eBasicTypeInt",
        "int16": "eBasicTypeShort",
        "int8": "eBasicTypeSignedChar",
        "uint64": "eBasicTypeUnsignedLongLong",
        "uint32": "eBasicTypeUnsignedInt",
        "uint16": "eBasicTypeUnsignedShort",
        "uint8": "eBasicTypeUnsignedChar",
        "float64": "eBasicTypeDouble",
        "float32": "eBasicTypeFloat",
        "bool": "eBasicTypeBool",
    }
    if cy_type in basic_map:
        enum_val = getattr(_LLDB, basic_map[cy_type], None)  # noqa: B009
        if enum_val is not None:
            return _getattr_call(target, "GetBasicType", enum_val)
    if cy_type == "str":
        return _getattr_call(target, "FindFirstType", "cy_str_t")
    if cy_type.startswith("list[") and cy_type.endswith("]"):
        inner = cy_type[5:-1]
        storage = _getattr_call(target, "FindFirstType", f"cy_list_storage[{inner}]")
        if storage is not None and bool(_getattr_call(storage, "IsValid")):
            return _getattr_call(storage, "GetPointerType")
    if cy_type.startswith("dict[") and cy_type.endswith("]"):
        inner = cy_type[5:-1]
        storage = _getattr_call(target, "FindFirstType", f"cy_dict_storage[{inner}]")
        if storage is not None and bool(_getattr_call(storage, "IsValid")):
            return _getattr_call(storage, "GetPointerType")
    if cy_type.startswith("set[") and cy_type.endswith("]"):
        inner = cy_type[4:-1]
        storage = _getattr_call(target, "FindFirstType", f"cy_set_storage[{inner}]")
        if storage is not None and bool(_getattr_call(storage, "IsValid")):
            return _getattr_call(storage, "GetPointerType")
    found = _getattr_call(target, "FindFirstType", cy_type)
    if found is not None and bool(_getattr_call(found, "IsValid")):
        return found
    return None


def _variant_active_member(valobj: object) -> tuple[str, object | None] | None:
    base = _deref_if_pointer(valobj)
    vtype = _getattr_call(base, "GetType")
    type_name = str(_getattr_call(vtype, "GetName") or "").strip()
    if not (type_name.startswith("cy_variant[") and type_name.endswith("]")):
        return None
    inner = type_name[len("cy_variant[") : -1]
    variants_map = cast(dict[str, list[str]], _SESSION_STATE.get("variants") or {})
    members = variants_map.get(inner) or _split_top_level_pipes(inner)
    tag = _child_signed(base, "tag", -1)
    if tag < 0 or tag >= len(members):
        return None
    active_cy_type = members[tag]
    if active_cy_type == "None":
        return ("None", None)
    payload = _getattr_call(base, "GetChildMemberWithName", "payload")
    payload_addr = _int_from(_getattr_call(payload, "GetLoadAddress"), 0)
    target = _target_of(base)
    if payload_addr <= 0 or target is None:
        return (active_cy_type, None)
    sbtype = _resolve_cy_type_to_sbtype(target, active_cy_type)
    if sbtype is None or not bool(_getattr_call(sbtype, "IsValid")):
        return (active_cy_type, None)
    active_val = _getattr_call(base, "CreateValueFromAddress", "value", payload_addr, sbtype)
    return (active_cy_type, active_val)


def cy_variant_summary(valobj: object, _internal_dict: object) -> str:
    """将 ``cy_variant[...]`` 还原为当前激活 tag 对应分支的值与类型摘要。"""

    resolved = _variant_active_member(valobj)
    if resolved is None:
        return "<uninitialized variant>"
    active_type, active_val = resolved
    if active_type == "None":
        return "None"
    if active_val is None:
        return f"<{active_type}>"
    return f"{_format_sbvalue_inline(active_val, 1)} ({active_type})"


class CyVariantSyntheticProvider:
    """为 ``cy_variant[...]`` 暴露当前激活的 ``value`` 子节点。"""

    valobj: object
    _children: list[object]

    def __init__(self, valobj: object, _internal_dict: object) -> None:
        self.valobj = valobj
        self._children = []

    def update(self) -> bool:
        resolved = _variant_active_member(self.valobj)
        if resolved is None or resolved[1] is None:
            self._children = []
        else:
            self._children = [resolved[1]]
        return False

    def num_children(self) -> int:
        return len(self._children)

    def get_child_index(self, name: str) -> int:
        if name == "value" and self._children:
            return 0
        return -1

    def get_child_at_index(self, index: int) -> object | None:
        if index == 0 and self._children:
            return self._children[0]
        return None

    def has_children(self) -> bool:
        return bool(self._children)


def cy_vref_summary(valobj: object, _internal_dict: object) -> str:
    """将 ``cy_vref[...]`` 格式化为简洁接口引用摘要。"""

    base = _deref_if_pointer(valobj)
    data_ptr = _child_unsigned(base, "data", 0)
    if data_ptr == 0:
        return "None"
    return f"<interface ref @ 0x{data_ptr:x}>"


def configure_session(
    manifest_path: str,
    break_on_raised: bool = False,
    break_on_uncaught: bool = True,
) -> None:
    """加载 ``.cy-debug.json`` 并在当前 LLDB target 上安装 Cy 异常拦截钩子。"""

    path = Path(manifest_path)
    if path.is_file():
        raw = cast(dict[str, object], json.loads(path.read_text(encoding="utf-8")))
        _SESSION_STATE["manifest"] = raw
        raw_excs = raw.get("exceptions")
        _SESSION_STATE["exceptions"] = (
            {int(str(k)): str(v) for k, v in raw_excs.items()}
            if isinstance(raw_excs, Mapping)
            else {}
        )
        raw_globals = raw.get("globals")
        g_by_name: dict[str, dict[str, str]] = {}
        if isinstance(raw_globals, Mapping):
            for sym, g_item in raw_globals.items():
                if isinstance(g_item, Mapping):
                    g_name = str(g_item.get("name", sym))
                    g_by_name[g_name] = {
                        "symbol": str(g_item.get("symbol", sym)),
                        "cy_type": str(g_item.get("cy_type", "unknown")),
                    }
        _SESSION_STATE["globals_by_name"] = g_by_name
        raw_variants = raw.get("variants")
        _SESSION_STATE["variants"] = (
            {str(k): [str(m) for m in v] for k, v in raw_variants.items() if isinstance(v, list)}
            if isinstance(raw_variants, Mapping)
            else {}
        )

    set_exception_filters(break_on_raised, break_on_uncaught)


def set_exception_filters(break_on_raised: bool, break_on_uncaught: bool) -> None:
    """动态更新 ``Raised Exceptions`` 与 ``Uncaught Exceptions`` 断点启用状态。"""

    _SESSION_STATE["break_on_raised"] = bool(break_on_raised)
    _SESSION_STATE["break_on_uncaught"] = bool(break_on_uncaught)
    if _LLDB is None:
        return
    target = getattr(_LLDB, "target", None)  # noqa: B009
    if target is None or not bool(_getattr_call(target, "IsValid")):
        debugger = getattr(_LLDB, "debugger", None)  # noqa: B009
        target = _getattr_call(debugger, "GetSelectedTarget") if debugger is not None else None
    if target is None or not bool(_getattr_call(target, "IsValid")):
        return

    throw_bp_id = _int_from(_SESSION_STATE.get("throw_bp_id"), 0)
    if throw_bp_id == 0:
        bp = _getattr_call(target, "BreakpointCreateByName", "cy_throw")
        if bp is not None and bool(_getattr_call(bp, "IsValid")):
            _ = _getattr_call(bp, "SetScriptCallbackFunction", "lldb_formatters.on_cy_throw_hit")
            throw_bp_id = _int_from(_getattr_call(bp, "GetID"), 0)
            _SESSION_STATE["throw_bp_id"] = throw_bp_id
    else:
        bp = _getattr_call(target, "FindBreakpointByID", throw_bp_id)
    if bp is not None and bool(_getattr_call(bp, "IsValid")):
        # 只要开启了 raised 或 uncaught 之一，就保持 cy_throw 探针激活以捕获异常对象元数据。
        _ = _getattr_call(bp, "SetEnabled", bool(break_on_raised or break_on_uncaught))

    term_ids = cast(list[int], _SESSION_STATE.get("terminate_bp_ids") or [])
    if not term_ids:
        for sym in ("cy_terminate", "_ZSt9terminatev", "__cxa_call_unexpected"):
            tbp = _getattr_call(target, "BreakpointCreateByName", sym)
            if tbp is not None and bool(_getattr_call(tbp, "IsValid")):
                tid = _int_from(_getattr_call(tbp, "GetID"), 0)
                if tid > 0:
                    term_ids.append(tid)
        _SESSION_STATE["terminate_bp_ids"] = term_ids

    for tid in term_ids:
        tbp = _getattr_call(target, "FindBreakpointByID", tid)
        if tbp is not None and bool(_getattr_call(tbp, "IsValid")):
            _ = _getattr_call(tbp, "SetEnabled", bool(break_on_uncaught))


def on_cy_throw_hit(frame: object, _bp_loc: object, _internal_dict: object) -> bool:
    """在 ``cy_throw(cy_eh_exception_object*)`` 入口提取异常类型与消息，按过滤器决定是否停住。"""

    reg = _getattr_call(frame, "FindRegister", "arg1")
    if reg is None or not bool(_getattr_call(reg, "IsValid")):
        reg = _getattr_call(frame, "FindRegister", "x0")
    obj_addr = _int_from(_getattr_call(reg, "GetValueAsUnsigned", 0))
    thread = _getattr_call(frame, "GetThread")
    proc = _getattr_call(thread, "GetProcess") if thread is not None else None

    exc_name = "Exception"
    exc_msg = ""
    if proc is not None and obj_addr > 0:
        header = _read_process_bytes(proc, obj_addr, 24)
        if header is not None and len(header) == 24:
            type_id, msg_ptr, msg_len = struct.unpack("<qQq", header)
            exc_map = cast(dict[int, str], _SESSION_STATE.get("exceptions") or {})
            exc_name = exc_map.get(type_id, f"CyException({type_id})")
            if msg_ptr > 0 and 0 < msg_len <= _MAX_STR_BYTES:
                raw_msg = _read_process_bytes(proc, msg_ptr, msg_len)
                if raw_msg is not None:
                    exc_msg = raw_msg.decode("utf-8", errors="replace")

    _SESSION_STATE["last_exception"] = {
        "exceptionId": exc_name,
        "description": exc_msg,
    }
    return bool(_SESSION_STATE.get("break_on_raised", False))


def inspect_exception_json() -> str:
    """返回最近一次拦截到的 Cy 异常 JSON 标记串，供 DAP ``exceptionInfo`` 消费。"""

    recorded = _SESSION_STATE.get("last_exception")
    if not isinstance(recorded, Mapping):
        payload: dict[str, object] = {
            "exceptionId": "Exception",
            "description": "Uncaught Cy exception",
        }
    else:
        payload = dict(cast(Mapping[str, object], recorded))
    return "__CY_EXC__:" + json.dumps(payload, ensure_ascii=False)


class _CyEvalValue:
    """表示 Cy Watch 求值过程中的中间值（既可包装 ``SBValue``，也可包装 Python 标量）。"""

    sbvalue: object | None
    scalar: object
    has_scalar: bool
    cy_type: str

    def __init__(
        self,
        *,
        sbvalue: object | None = None,
        scalar: object = None,
        has_scalar: bool = False,
        cy_type: str = "unknown",
    ) -> None:
        self.sbvalue = sbvalue
        self.scalar = scalar
        self.has_scalar = has_scalar
        self.cy_type = cy_type

    def to_python_scalar(self) -> object:
        if self.has_scalar:
            return self.scalar
        val = self.sbvalue
        if val is None:
            raise ValueError("expression value is unavailable")
        vtype = _getattr_call(val, "GetType")
        tname = str(_getattr_call(vtype, "GetName") or "").strip()
        if tname in {"cy_str_t", "struct cy_str_t", "const cy_str_t"}:
            return _decode_cy_str_from_valobj(val) or ""
        if tname in {"bool", "_Bool"}:
            return bool(_int_from(_getattr_call(val, "GetValueAsUnsigned", 0)) & 1)
        if tname in {"float", "double", "float32", "float64"}:
            raw_v = str(_getattr_call(val, "GetValue") or "0")
            return float(raw_v)
        if tname.startswith("cy_variant"):
            resolved = _variant_active_member(val)
            if resolved is not None and resolved[1] is not None:
                return _CyEvalValue(sbvalue=resolved[1], cy_type=resolved[0]).to_python_scalar()
            if resolved is not None and resolved[0] == "None":
                return None
        signed = _getattr_call(val, "GetValueAsSigned", None)
        if isinstance(signed, int):
            return signed
        raise ValueError(f"cannot convert {self.cy_type} to scalar")

    def render(self) -> tuple[str, str]:
        if self.has_scalar:
            sc = self.scalar
            if isinstance(sc, bool):
                return ("True" if sc else "False", "bool")
            if isinstance(sc, int):
                return (str(sc), "int64")
            if isinstance(sc, float):
                return (repr(sc), "float64")
            if isinstance(sc, str):
                return (repr(sc), "str")
            if sc is None:
                return ("None", "None")
            return (repr(sc), self.cy_type)
        if self.sbvalue is not None:
            return (_format_sbvalue_inline(self.sbvalue, 0), self.cy_type)
        return ("None", "None")


def _lookup_identifier_in_frame(frame: object, name: str) -> _CyEvalValue:
    var = _getattr_call(frame, "FindVariable", name)
    if var is not None and bool(_getattr_call(var, "IsValid")):
        raw_t = str(_getattr_call(_getattr_call(var, "GetType"), "GetName") or "")
        return _CyEvalValue(sbvalue=var, cy_type=raw_t)

    globals_map = cast(dict[str, dict[str, str]], _SESSION_STATE.get("globals_by_name") or {})
    g_info = globals_map.get(name)
    thread = _getattr_call(frame, "GetThread")
    proc = _getattr_call(thread, "GetProcess") if thread is not None else None
    target = _getattr_call(proc, "GetTarget") if proc is not None else None
    if g_info is not None and target is not None:
        gvar = _getattr_call(target, "FindFirstGlobalVariable", g_info["symbol"])
        if gvar is not None and bool(_getattr_call(gvar, "IsValid")):
            return _CyEvalValue(sbvalue=gvar, cy_type=g_info["cy_type"])
    raise NameError(f"未找到变量 '{name}'")


def _eval_attribute(receiver: _CyEvalValue, attr: str) -> _CyEvalValue:
    if receiver.sbvalue is None:
        raise AttributeError(f"'{receiver.cy_type}' 不支持属性 '.{attr}'")
    val = receiver.sbvalue
    vtype = _getattr_call(val, "GetType")
    tname = str(_getattr_call(vtype, "GetName") or "").strip()
    if tname.startswith("cy_variant"):
        resolved = _variant_active_member(val)
        if resolved is None or resolved[1] is None:
            raise AttributeError(f"variant 当前分支不支持属性 '.{attr}'")
        val = resolved[1]
    base = _deref_if_pointer(val)
    raw_base = _getattr_call(base, "GetNonSyntheticValue") or base
    child = _getattr_call(raw_base, "GetChildMemberWithName", attr)
    if child is None or not bool(_getattr_call(child, "IsValid")):
        raise AttributeError(f"类型 '{receiver.cy_type}' 没有字段 '{attr}'")
    ct = str(_getattr_call(_getattr_call(child, "GetType"), "GetName") or "")
    return _CyEvalValue(sbvalue=child, cy_type=ct)


def _eval_subscript(container: _CyEvalValue, key_val: _CyEvalValue) -> _CyEvalValue:
    key_scalar = key_val.to_python_scalar()
    if container.has_scalar and isinstance(container.scalar, str):
        if not isinstance(key_scalar, int):
            raise TypeError("str 下标必须为整数")
        return _CyEvalValue(scalar=container.scalar[key_scalar], has_scalar=True, cy_type="str")
    val = container.sbvalue
    if val is None:
        raise TypeError(f"'{container.cy_type}' 不支持下标访问")
    tname = str(_getattr_call(_getattr_call(val, "GetType"), "GetName") or "").strip()
    if tname in {"cy_str_t", "struct cy_str_t", "const cy_str_t"}:
        s = _decode_cy_str_from_valobj(val) or ""
        if not isinstance(key_scalar, int):
            raise TypeError("str 下标必须为整数")
        return _CyEvalValue(scalar=s[key_scalar], has_scalar=True, cy_type="str")
    if tname.startswith("cy_list"):
        if not isinstance(key_scalar, int):
            raise TypeError("list 下标必须为整数")
        parsed = _list_active_elements(val, _MAX_HASH_CAP)
        if parsed is None:
            raise ValueError("list 尚未初始化")
        total_len, items = parsed
        idx = key_scalar + total_len if key_scalar < 0 else key_scalar
        if idx < 0 or idx >= len(items):
            raise IndexError(f"list 下标越界: {key_scalar}")
        elem = items[idx]
        et = str(_getattr_call(_getattr_call(elem, "GetType"), "GetName") or "")
        return _CyEvalValue(sbvalue=elem, cy_type=et)
    if tname.startswith("cy_dict"):
        parsed_d = _dict_active_entries(val, _MAX_HASH_CAP)
        if parsed_d is None:
            raise ValueError("dict 尚未初始化")
        for k_sb, v_sb in parsed_d[1]:
            k_py = _CyEvalValue(sbvalue=k_sb).to_python_scalar()
            if k_py == key_scalar:
                vt = str(_getattr_call(_getattr_call(v_sb, "GetType"), "GetName") or "")
                return _CyEvalValue(sbvalue=v_sb, cy_type=vt)
        raise KeyError(f"dict 中不存在键 {key_scalar!r}")
    if tname.startswith("cy_tuple") or bool(
        _getattr_call(_getattr_call(val, "GetType"), "IsArrayType")
    ):
        if not isinstance(key_scalar, int):
            raise TypeError("下标必须为整数")
        raw = _getattr_call(val, "GetNonSyntheticValue") or val
        count = _int_from(_getattr_call(raw, "GetNumChildren"), 0)
        idx = key_scalar + count if key_scalar < 0 else key_scalar
        if idx < 0 or idx >= count:
            raise IndexError(f"下标越界: {key_scalar}")
        elem = _getattr_call(raw, "GetChildAtIndex", idx)
        et = str(_getattr_call(_getattr_call(elem, "GetType"), "GetName") or "")
        return _CyEvalValue(sbvalue=elem, cy_type=et)
    raise TypeError(f"类型 '{tname}' 不支持下标访问")


def _eval_len(target_val: _CyEvalValue) -> _CyEvalValue:
    if target_val.has_scalar and isinstance(target_val.scalar, str):
        return _CyEvalValue(scalar=len(target_val.scalar), has_scalar=True, cy_type="int64")
    val = target_val.sbvalue
    if val is None:
        raise TypeError("len() 目标无效")
    tname = str(_getattr_call(_getattr_call(val, "GetType"), "GetName") or "").strip()
    if tname in {"cy_str_t", "struct cy_str_t", "const cy_str_t"}:
        s = _decode_cy_str_from_valobj(val)
        if s is None:
            raise ValueError("str 尚未初始化")
        base = _deref_if_pointer(val)
        return _CyEvalValue(scalar=_child_signed(base, "len", 0), has_scalar=True, cy_type="int64")
    if tname.startswith(("cy_list", "cy_dict", "cy_set")):
        base = _deref_if_pointer(val)
        return _CyEvalValue(scalar=_child_signed(base, "len", 0), has_scalar=True, cy_type="int64")
    if tname.startswith("cy_tuple") or bool(
        _getattr_call(_getattr_call(val, "GetType"), "IsArrayType")
    ):
        raw = _getattr_call(val, "GetNonSyntheticValue") or val
        n = _int_from(_getattr_call(raw, "GetNumChildren"), 0)
        return _CyEvalValue(scalar=n, has_scalar=True, cy_type="int64")
    raise TypeError(f"类型 '{tname}' 不支持 len()")


def _eval_ast(node: ast.AST, frame: object) -> _CyEvalValue:
    if isinstance(node, ast.Expression):
        return _eval_ast(node.body, frame)
    if isinstance(node, ast.Constant):
        v = node.value
        t = (
            "bool"
            if isinstance(v, bool)
            else "int64"
            if isinstance(v, int)
            else "float64"
            if isinstance(v, float)
            else "str"
            if isinstance(v, str)
            else "None"
        )
        return _CyEvalValue(scalar=v, has_scalar=True, cy_type=t)
    if isinstance(node, ast.Name):
        if node.id == "True":
            return _CyEvalValue(scalar=True, has_scalar=True, cy_type="bool")
        if node.id == "False":
            return _CyEvalValue(scalar=False, has_scalar=True, cy_type="bool")
        if node.id == "None":
            return _CyEvalValue(scalar=None, has_scalar=True, cy_type="None")
        return _lookup_identifier_in_frame(frame, node.id)
    if isinstance(node, ast.Attribute):
        return _eval_attribute(_eval_ast(node.value, frame), node.attr)
    if isinstance(node, ast.Subscript):
        return _eval_subscript(_eval_ast(node.value, frame), _eval_ast(node.slice, frame))
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id == "len" and len(node.args) == 1:
            return _eval_len(_eval_ast(node.args[0], frame))
        raise ValueError("调试检视仅支持只读内建函数 len(x)")
    if isinstance(node, ast.UnaryOp):
        operand = _eval_ast(node.operand, frame).to_python_scalar()
        if isinstance(node.op, ast.USub) and isinstance(operand, (int, float)):
            return _CyEvalValue(scalar=-operand, has_scalar=True)
        if isinstance(node.op, ast.UAdd) and isinstance(operand, (int, float)):
            return _CyEvalValue(scalar=+operand, has_scalar=True)
        if isinstance(node.op, ast.Not):
            return _CyEvalValue(scalar=not bool(operand), has_scalar=True, cy_type="bool")
    if isinstance(node, ast.BinOp):
        left = cast(int | float | str, _eval_ast(node.left, frame).to_python_scalar())
        right = cast(int | float | str, _eval_ast(node.right, frame).to_python_scalar())
        if isinstance(node.op, ast.Add):
            res = cast(int, left) + cast(int, right)
            return _CyEvalValue(scalar=res, has_scalar=True)
        if isinstance(node.op, ast.Sub) and isinstance(left, (int, float)) and isinstance(
            right, (int, float)
        ):
            return _CyEvalValue(scalar=left - right, has_scalar=True)
        if isinstance(node.op, ast.Mult) and isinstance(left, (int, float)) and isinstance(
            right, (int, float)
        ):
            return _CyEvalValue(scalar=left * right, has_scalar=True)
        if isinstance(node.op, ast.FloorDiv) and isinstance(left, int) and isinstance(right, int):
            return _CyEvalValue(scalar=left // right, has_scalar=True)
        if isinstance(node.op, ast.Mod) and isinstance(left, int) and isinstance(right, int):
            return _CyEvalValue(scalar=left % right, has_scalar=True)
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        lhs = _eval_ast(node.left, frame).to_python_scalar()
        rhs = _eval_ast(node.comparators[0], frame).to_python_scalar()
        op = node.ops[0]
        cmp_res = False
        if isinstance(op, ast.Eq):
            cmp_res = lhs == rhs
        elif isinstance(op, ast.NotEq):
            cmp_res = lhs != rhs
        elif isinstance(op, ast.Lt):
            cmp_res = cast(int, lhs) < cast(int, rhs)
        elif isinstance(op, ast.LtE):
            cmp_res = cast(int, lhs) <= cast(int, rhs)
        elif isinstance(op, ast.Gt):
            cmp_res = cast(int, lhs) > cast(int, rhs)
        elif isinstance(op, ast.GtE):
            cmp_res = cast(int, lhs) >= cast(int, rhs)
        else:
            raise ValueError("不支持的比较运算符")
        return _CyEvalValue(scalar=cmp_res, has_scalar=True, cy_type="bool")
    raise ValueError("Watch 仅支持只读 Cy 检视表达式（变量、属性、下标、len 与基础运算）")


def eval_watch_json(expression: str) -> str:
    """在当前选中 ``lldb.frame`` 上只读求值 Cy 表达式，返回 JSON 标记行。"""

    if _LLDB is None:
        return "__CY_EVAL__:" + json.dumps({"ok": False, "error": "LLDB runtime unavailable"})
    frame = getattr(_LLDB, "frame", None)  # noqa: B009
    if frame is None or not bool(_getattr_call(frame, "IsValid")):
        return "__CY_EVAL__:" + json.dumps({"ok": False, "error": "当前没有活跃调试栈帧"})
    try:
        parsed = ast.parse(expression.strip(), mode="eval")
        evaluated = _eval_ast(parsed, frame)
        val_str, cy_type = evaluated.render()
        payload: dict[str, object] = {"ok": True, "result": val_str, "type": cy_type}
    except (
        SyntaxError,
        NameError,
        AttributeError,
        IndexError,
        KeyError,
        TypeError,
        ValueError,
        ZeroDivisionError,
    ) as exc:
        payload = {"ok": False, "error": str(exc)}
    return "__CY_EVAL__:" + json.dumps(payload, ensure_ascii=False)


def __lldb_init_module(debugger: object, _internal_dict: object) -> None:
    """在 LLDB 导入本脚本时自动注册并启用全部 Cy 类型摘要与树状展开器。"""

    mod = __name__
    commands = (
        f"type summary add -w cy -F {mod}.cy_str_summary cy_str_t",
        f'type summary add -w cy -x -F {mod}.cy_list_summary "^cy_list(\\[.*\\])?$"',
        f'type summary add -w cy -x -F {mod}.cy_list_summary "^cy_list_storage\\[.*\\]$"',
        f'type synthetic add -w cy -x -l {mod}.CyListSyntheticProvider "^cy_list(\\[.*\\])?$"',
        f'type synthetic add -w cy -x -l {mod}.CyListSyntheticProvider "^cy_list_storage\\[.*\\]$"',
        f'type summary add -w cy -x -F {mod}.cy_dict_summary "^cy_dict(\\[.*\\])?$"',
        f'type summary add -w cy -x -F {mod}.cy_dict_summary "^cy_dict_storage\\[.*\\]$"',
        f'type synthetic add -w cy -x -l {mod}.CyDictSyntheticProvider "^cy_dict(\\[.*\\])?$"',
        f'type synthetic add -w cy -x -l {mod}.CyDictSyntheticProvider "^cy_dict_storage\\[.*\\]$"',
        f'type summary add -w cy -x -F {mod}.cy_set_summary "^cy_set(\\[.*\\])?$"',
        f'type summary add -w cy -x -F {mod}.cy_set_summary "^cy_set_storage\\[.*\\]$"',
        f'type synthetic add -w cy -x -l {mod}.CySetSyntheticProvider "^cy_set(\\[.*\\])?$"',
        f'type synthetic add -w cy -x -l {mod}.CySetSyntheticProvider "^cy_set_storage\\[.*\\]$"',
        f'type summary add -w cy -x -F {mod}.cy_tuple_summary "^cy_tuple\\[.*\\]$"',
        f'type synthetic add -w cy -x -l {mod}.CyTupleSyntheticProvider "^cy_tuple\\[.*\\]$"',
        f'type summary add -w cy -x -F {mod}.cy_variant_summary "^cy_variant\\[.*\\]$"',
        f'type synthetic add -w cy -x -l {mod}.CyVariantSyntheticProvider "^cy_variant\\[.*\\]$"',
        f'type summary add -w cy -x -F {mod}.cy_vref_summary "^cy_vref\\[.*\\]$"',
        "type category enable cy",
    )
    for cmd in commands:
        _ = _getattr_call(debugger, "HandleCommand", cmd)
