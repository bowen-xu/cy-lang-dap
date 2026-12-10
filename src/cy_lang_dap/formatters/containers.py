"""Cy 字符串、容器、``variant`` 与 ``vref`` 的 LLDB 摘要及树状展开器。"""

from __future__ import annotations

from typing import cast

from cy_lang_dap.formatters.lldb_memory import (
    MAX_HASH_CAP,
    MAX_PREVIEW_ITEMS,
    MAX_SYNTHETIC_CHILDREN,
    SESSION_STATE,
    child_signed,
    child_unsigned,
    decode_cy_str_from_valobj,
    deref_if_pointer,
    getattr_call,
    int_from,
    process_of,
    read_process_bytes,
    resolve_cy_type_to_sbtype,
    split_top_level_pipes,
    target_of,
)

__all__: list[str] = [
    "CyDictSyntheticProvider",
    "CyListSyntheticProvider",
    "CySetSyntheticProvider",
    "CyTupleSyntheticProvider",
    "CyVariantSyntheticProvider",
    "cy_dict_summary",
    "cy_list_summary",
    "cy_set_summary",
    "cy_str_summary",
    "cy_tuple_summary",
    "cy_variant_summary",
    "cy_vref_summary",
    "dict_active_entries",
    "format_sbvalue_inline",
    "list_active_elements",
    "variant_active_member",
]


def format_sbvalue_inline(valobj: object, depth: int = 0) -> str:
    """将任意 ``SBValue`` 递归渲染为单行 Cy 值文本。"""

    if valobj is None or not bool(getattr_call(valobj, "IsValid")):
        return "<invalid>"
    if depth > 3:
        return "..."
    vtype = getattr_call(valobj, "GetType")
    type_name = str(getattr_call(vtype, "GetName") or "").strip()

    if type_name in {"cy_str_t", "struct cy_str_t", "const cy_str_t"}:
        decoded = decode_cy_str_from_valobj(valobj)
        return repr(decoded) if decoded is not None else "<uninitialized str>"
    if type_name in {"bool", "_Bool"}:
        uval = int_from(getattr_call(valobj, "GetValueAsUnsigned", 0))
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

    summary = getattr_call(valobj, "GetSummary")
    if isinstance(summary, str) and summary:
        return summary
    val_str = getattr_call(valobj, "GetValue")
    if isinstance(val_str, str) and val_str:
        if bool(getattr_call(vtype, "IsPointerType")):
            addr = int_from(getattr_call(valobj, "GetValueAsUnsigned", 0))
            if addr != 0:
                deref = getattr_call(valobj, "Dereference")
                if deref is not None and bool(getattr_call(deref, "IsValid")):
                    return format_sbvalue_inline(deref, depth + 1)
        return val_str

    base = getattr_call(valobj, "GetNonSyntheticValue") or valobj
    num_children = int_from(getattr_call(base, "GetNumChildren"), 0)
    if num_children > 0:
        parts: list[str] = []
        for idx in range(min(num_children, MAX_PREVIEW_ITEMS)):
            ch = getattr_call(base, "GetChildAtIndex", idx)
            ch_name = str(getattr_call(ch, "GetName") or f"_{idx}")
            parts.append(f"{ch_name}={format_sbvalue_inline(ch, depth + 1)}")
        if num_children > MAX_PREVIEW_ITEMS:
            parts.append("...")
        short_cls = type_name.rstrip("*").strip()
        return f"{short_cls}({', '.join(parts)})"
    return f"<{type_name or 'value'}>"


def cy_str_summary(valobj: object, _internal_dict: object) -> str:
    """将 ``cy_str_t { ptr, len }`` 格式化为带引号的 UTF-8 字符串字面量。"""

    decoded = decode_cy_str_from_valobj(valobj)
    return repr(decoded) if decoded is not None else "<uninitialized str>"


def list_active_elements(valobj: object, limit: int) -> tuple[int, list[object]] | None:
    """读取 ``cy_list[T]`` 的已初始化有效元素列表。"""

    non_synth = getattr_call(valobj, "GetNonSyntheticValue") or valobj
    vtype = getattr_call(non_synth, "GetType")
    if bool(getattr_call(vtype, "IsPointerType")):
        if int_from(getattr_call(non_synth, "GetValueAsUnsigned", 0)) == 0:
            return (0, [])
    base = deref_if_pointer(non_synth)
    length = child_signed(base, "len", -1)
    cap = child_signed(base, "cap", -1)
    elem_size = child_signed(base, "elem_size", -1)
    data_child = getattr_call(base, "GetChildMemberWithName", "data")
    data_addr = int_from(getattr_call(data_child, "GetValueAsUnsigned", 0))
    states_addr = child_unsigned(base, "elem_states", 0)
    if length < 0 or cap < length or cap > 1_000_000:
        return None
    if length == 0:
        return (0, [])
    if data_addr == 0 or elem_size <= 0 or elem_size > 65536 or data_child is None:
        return None

    elem_type = getattr_call(getattr_call(data_child, "GetType"), "GetPointeeType")
    if elem_type is None or not bool(getattr_call(elem_type, "IsValid")):
        return None

    proc = process_of(base)
    count = min(length, limit)
    states = (
        read_process_bytes(proc, states_addr, count)
        if (proc is not None and states_addr != 0)
        else None
    )
    items: list[object] = []
    for idx in range(count):
        if states is not None and idx < len(states) and states[idx] == 0:
            continue
        item = getattr_call(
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

    parsed = list_active_elements(valobj, MAX_PREVIEW_ITEMS)
    if parsed is None:
        return "<uninitialized list>"
    total_len, items = parsed
    rendered = [format_sbvalue_inline(item, 1) for item in items]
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
        parsed = list_active_elements(self.valobj, MAX_SYNTHETIC_CHILDREN)
        self._items = [] if parsed is None else parsed[1]
        return False

    def num_children(self) -> int:
        return len(self._items)

    def get_child_index(self, name: str) -> int:
        for idx, item in enumerate(self._items):
            if str(getattr_call(item, "GetName") or "") == name:
                return idx
        return -1

    def get_child_at_index(self, index: int) -> object | None:
        return self._items[index] if 0 <= index < len(self._items) else None

    def has_children(self) -> bool:
        return bool(self._items)


def dict_active_entries(
    valobj: object,
    limit: int,
) -> tuple[int, list[tuple[object, object]]] | None:
    """扫描哈希表 ``states == 1`` 的活跃槽位提取 ``(key_sbval, val_sbval)``。"""

    non_synth = getattr_call(valobj, "GetNonSyntheticValue") or valobj
    vtype = getattr_call(non_synth, "GetType")
    if bool(getattr_call(vtype, "IsPointerType")):
        if int_from(getattr_call(non_synth, "GetValueAsUnsigned", 0)) == 0:
            return (0, [])
    base = deref_if_pointer(non_synth)
    length = child_signed(base, "len", -1)
    cap = child_signed(base, "cap", -1)
    key_size = child_signed(base, "key_size", -1)
    val_size = child_signed(base, "value_size", -1)
    keys_child = getattr_call(base, "GetChildMemberWithName", "keys")
    vals_child = getattr_call(base, "GetChildMemberWithName", "values")
    keys_addr = int_from(getattr_call(keys_child, "GetValueAsUnsigned", 0))
    vals_addr = int_from(getattr_call(vals_child, "GetValueAsUnsigned", 0))
    states_addr = child_unsigned(base, "states", 0)

    if length < 0 or cap < 0 or cap > MAX_HASH_CAP:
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

    key_type = getattr_call(getattr_call(keys_child, "GetType"), "GetPointeeType")
    val_type = getattr_call(getattr_call(vals_child, "GetType"), "GetPointeeType")
    proc = process_of(base)
    if key_type is None or val_type is None or proc is None:
        return None
    states = read_process_bytes(proc, states_addr, cap)
    if states is None:
        return None

    pairs: list[tuple[object, object]] = []
    for slot in range(cap):
        if states[slot] != 1:
            continue
        k_val = getattr_call(
            base,
            "CreateValueFromAddress",
            f"key_{slot}",
            keys_addr + slot * key_size,
            key_type,
        )
        k_label = format_sbvalue_inline(k_val, 1) if k_val is not None else str(slot)
        v_val = getattr_call(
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

    parsed = dict_active_entries(valobj, MAX_PREVIEW_ITEMS)
    if parsed is None:
        return "<uninitialized dict>"
    total_len, pairs = parsed
    rendered = [
        f"{format_sbvalue_inline(k, 1)}: {format_sbvalue_inline(v, 1)}"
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
        parsed = dict_active_entries(self.valobj, MAX_SYNTHETIC_CHILDREN)
        self._values = [] if parsed is None else [v for _, v in parsed[1]]
        return False

    def num_children(self) -> int:
        return len(self._values)

    def get_child_index(self, name: str) -> int:
        for idx, item in enumerate(self._values):
            if str(getattr_call(item, "GetName") or "") == name:
                return idx
        return -1

    def get_child_at_index(self, index: int) -> object | None:
        return self._values[index] if 0 <= index < len(self._values) else None

    def has_children(self) -> bool:
        return bool(self._values)


def _set_active_elements(valobj: object, limit: int) -> tuple[int, list[object]] | None:
    non_synth = getattr_call(valobj, "GetNonSyntheticValue") or valobj
    vtype = getattr_call(non_synth, "GetType")
    if bool(getattr_call(vtype, "IsPointerType")):
        if int_from(getattr_call(non_synth, "GetValueAsUnsigned", 0)) == 0:
            return (0, [])
    base = deref_if_pointer(non_synth)
    length = child_signed(base, "len", -1)
    cap = child_signed(base, "cap", -1)
    elem_size = child_signed(base, "elem_size", -1)
    elems_child = getattr_call(base, "GetChildMemberWithName", "elems")
    elems_addr = int_from(getattr_call(elems_child, "GetValueAsUnsigned", 0))
    states_addr = child_unsigned(base, "states", 0)
    if length < 0 or cap < 0 or cap > MAX_HASH_CAP:
        return None
    if length == 0 or cap == 0:
        return (0, [])
    if elems_addr == 0 or states_addr == 0 or elem_size <= 0 or elems_child is None:
        return None
    elem_type = getattr_call(getattr_call(elems_child, "GetType"), "GetPointeeType")
    proc = process_of(base)
    if elem_type is None or proc is None:
        return None
    states = read_process_bytes(proc, states_addr, cap)
    if states is None:
        return None

    items: list[object] = []
    for slot in range(cap):
        if states[slot] != 1:
            continue
        item = getattr_call(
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

    parsed = _set_active_elements(valobj, MAX_PREVIEW_ITEMS)
    if parsed is None:
        return "<uninitialized set>"
    total_len, items = parsed
    if total_len == 0:
        return "set()"
    rendered = [format_sbvalue_inline(item, 1) for item in items]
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
        parsed = _set_active_elements(self.valobj, MAX_SYNTHETIC_CHILDREN)
        self._items = [] if parsed is None else parsed[1]
        return False

    def num_children(self) -> int:
        return len(self._items)

    def get_child_index(self, name: str) -> int:
        for idx, item in enumerate(self._items):
            if str(getattr_call(item, "GetName") or "") == name:
                return idx
        return -1

    def get_child_at_index(self, index: int) -> object | None:
        return self._items[index] if 0 <= index < len(self._items) else None

    def has_children(self) -> bool:
        return bool(self._items)


def cy_tuple_summary(valobj: object, _internal_dict: object) -> str:
    """将 ``cy_tuple[...]`` 格式化为 ``(v0, v1, ...)`` 预览摘要。"""

    base = getattr_call(valobj, "GetNonSyntheticValue") or valobj
    count = int_from(getattr_call(base, "GetNumChildren"), 0)
    parts = [
        format_sbvalue_inline(getattr_call(base, "GetChildAtIndex", idx), 1)
        for idx in range(min(count, MAX_PREVIEW_ITEMS))
    ]
    if count == 1:
        return f"({parts[0]},)"
    if count > MAX_PREVIEW_ITEMS:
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
        base = getattr_call(self.valobj, "GetNonSyntheticValue") or self.valobj
        count = int_from(getattr_call(base, "GetNumChildren"), 0)
        items: list[object] = []
        for idx in range(min(count, MAX_SYNTHETIC_CHILDREN)):
            child = getattr_call(base, "GetChildAtIndex", idx)
            if child is None:
                continue
            addr = int_from(getattr_call(child, "GetLoadAddress"), 0)
            ctype = getattr_call(child, "GetType")
            renamed = (
                getattr_call(base, "CreateValueFromAddress", f"[{idx}]", addr, ctype)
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
        return self._children[index] if 0 <= index < len(self._children) else None

    def has_children(self) -> bool:
        return bool(self._children)


def variant_active_member(valobj: object) -> tuple[str, object | None] | None:
    """按 ``cy_variant`` 当前 ``tag`` 动态投影激活分支的 Cy 类型与值。"""

    base = deref_if_pointer(valobj)
    vtype = getattr_call(base, "GetType")
    type_name = str(getattr_call(vtype, "GetName") or "").strip()
    if not (type_name.startswith("cy_variant[") and type_name.endswith("]")):
        return None
    inner = type_name[len("cy_variant[") : -1]
    variants_map = cast(dict[str, list[str]], SESSION_STATE.get("variants") or {})
    members = variants_map.get(inner) or split_top_level_pipes(inner)
    tag = child_signed(base, "tag", -1)
    if tag < 0 or tag >= len(members):
        return None
    active_cy_type = members[tag]
    if active_cy_type == "None":
        return ("None", None)
    payload = getattr_call(base, "GetChildMemberWithName", "payload")
    payload_addr = int_from(getattr_call(payload, "GetLoadAddress"), 0)
    target = target_of(base)
    if payload_addr <= 0 or target is None:
        return (active_cy_type, None)
    sbtype = resolve_cy_type_to_sbtype(target, active_cy_type)
    if sbtype is None or not bool(getattr_call(sbtype, "IsValid")):
        return (active_cy_type, None)
    active_val = getattr_call(base, "CreateValueFromAddress", "value", payload_addr, sbtype)
    return (active_cy_type, active_val)


def cy_variant_summary(valobj: object, _internal_dict: object) -> str:
    """将 ``cy_variant[...]`` 还原为当前激活 tag 对应分支的值与类型摘要。"""

    resolved = variant_active_member(valobj)
    if resolved is None:
        return "<uninitialized variant>"
    active_type, active_val = resolved
    if active_type == "None":
        return "None"
    if active_val is None:
        return f"<{active_type}>"
    return f"{format_sbvalue_inline(active_val, 1)} ({active_type})"


class CyVariantSyntheticProvider:
    """为 ``cy_variant[...]`` 暴露当前激活的 ``value`` 子节点。"""

    valobj: object
    _children: list[object]

    def __init__(self, valobj: object, _internal_dict: object) -> None:
        self.valobj = valobj
        self._children = []

    def update(self) -> bool:
        resolved = variant_active_member(self.valobj)
        self._children = [] if (resolved is None or resolved[1] is None) else [resolved[1]]
        return False

    def num_children(self) -> int:
        return len(self._children)

    def get_child_index(self, name: str) -> int:
        return 0 if (name == "value" and self._children) else -1

    def get_child_at_index(self, index: int) -> object | None:
        return self._children[0] if (index == 0 and self._children) else None

    def has_children(self) -> bool:
        return bool(self._children)


def cy_vref_summary(valobj: object, _internal_dict: object) -> str:
    """将 ``cy_vref[...]`` 格式化为简洁接口引用摘要。"""

    base = deref_if_pointer(valobj)
    data_ptr = child_unsigned(base, "data", 0)
    if data_ptr == 0:
        return "None"
    return f"<interface ref @ 0x{data_ptr:x}>"
