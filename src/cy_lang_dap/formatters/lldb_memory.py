"""封装与 LLDB ``SBValue`` / ``SBProcess`` 内存读取交互的底层工具与会话状态表。"""

from __future__ import annotations

__all__: list[str] = [
    "LLDB_MODULE",
    "MAX_HASH_CAP",
    "MAX_PREVIEW_ITEMS",
    "MAX_STR_BYTES",
    "MAX_SYNTHETIC_CHILDREN",
    "SESSION_STATE",
    "child_signed",
    "child_unsigned",
    "decode_cy_str_from_valobj",
    "deref_if_pointer",
    "getattr_call",
    "int_from",
    "new_sb_error",
    "process_of",
    "read_process_bytes",
    "resolve_cy_type_to_sbtype",
    "split_top_level_pipes",
    "target_of",
]

try:
    import lldb as _lldb_mod  # pyright: ignore[reportMissingImports]
except ImportError:
    _lldb_mod = None

LLDB_MODULE: object | None = _lldb_mod

MAX_PREVIEW_ITEMS: int = 8
MAX_SYNTHETIC_CHILDREN: int = 100
MAX_STR_BYTES: int = 4096
MAX_HASH_CAP: int = 65536

SESSION_STATE: dict[str, object] = {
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


def getattr_call(target: object, method_name: str, *args: object) -> object:
    """在动态 ``lldb.SB*`` 句柄上安全调用方法。"""

    fn = getattr(target, method_name, None)  # noqa: B009
    if callable(fn):
        return fn(*args)
    return None


def new_sb_error() -> object:
    """创建新的 ``lldb.SBError`` 实例（脱机单测时返回 ``None``）。"""

    if LLDB_MODULE is None:
        return None
    return getattr_call(LLDB_MODULE, "SBError")


def read_process_bytes(process: object, address: int, size: int) -> bytes | None:
    """从被调试进程虚拟地址安全读取字节切片。"""

    if address <= 0 or size < 0:
        return None
    if size == 0:
        return b""
    err = new_sb_error()
    data = getattr_call(process, "ReadMemory", address, size, err)
    ok = bool(getattr_call(err, "Success")) if err is not None else False
    if ok and isinstance(data, (bytes, bytearray)):
        return bytes(data)
    return None


def int_from(raw: object, default: int = 0) -> int:
    """将动态返回对象窄化为整数。"""

    if isinstance(raw, int):
        return raw
    return default


def deref_if_pointer(valobj: object) -> object:
    """若 ``SBValue`` 为非空指针则解引用并剥离合成包装层以读取原始结构体成员。"""

    non_synth = getattr_call(valobj, "GetNonSyntheticValue") or valobj
    vtype = getattr_call(non_synth, "GetType")
    if bool(getattr_call(vtype, "IsPointerType")):
        addr = int_from(getattr_call(non_synth, "GetValueAsUnsigned"), 0)
        if addr == 0:
            return non_synth
        deref = getattr_call(non_synth, "Dereference")
        if deref is not None:
            return getattr_call(deref, "GetNonSyntheticValue") or deref
    return non_synth


def child_signed(struct_val: object, name: str, default: int = -1) -> int:
    """读取结构体指定有符号整数字段。"""

    child = getattr_call(struct_val, "GetChildMemberWithName", name)
    if child is None or not bool(getattr_call(child, "IsValid")):
        return default
    raw = getattr_call(child, "GetValueAsSigned", default)
    return raw if isinstance(raw, int) else default


def child_unsigned(struct_val: object, name: str, default: int = 0) -> int:
    """读取结构体指定无符号整数字段或指针地址。"""

    child = getattr_call(struct_val, "GetChildMemberWithName", name)
    if child is None or not bool(getattr_call(child, "IsValid")):
        return default
    raw = getattr_call(child, "GetValueAsUnsigned", default)
    return raw if isinstance(raw, int) else default


def process_of(valobj: object) -> object | None:
    """返回 ``SBValue`` 关联的 ``SBProcess``。"""

    return getattr_call(valobj, "GetProcess")


def target_of(valobj: object) -> object | None:
    """返回 ``SBValue`` 关联的 ``SBTarget``。"""

    return getattr_call(valobj, "GetTarget")


def decode_cy_str_from_valobj(valobj: object) -> str | None:
    """从 ``cy_str_t { ptr, len }`` 读取并解码 UTF-8 文本。"""

    base = deref_if_pointer(valobj)
    ptr = child_unsigned(base, "ptr", 0)
    length = child_signed(base, "len", -1)
    if length == 0:
        return ""
    if length < 0 or length > 1_000_000 or ptr == 0:
        return None
    proc = process_of(base)
    if proc is None:
        return None
    read_len = min(length, MAX_STR_BYTES)
    raw = read_process_bytes(proc, ptr, read_len)
    if raw is None:
        return None
    text = raw.decode("utf-8", errors="replace")
    if length > read_len:
        text += "..."
    return text


def split_top_level_pipes(inner: str) -> list[str]:
    """按顶层 ``|`` 拆分 ``cy_variant[T1 | T2]`` 的分支类型名。"""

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


def resolve_cy_type_to_sbtype(target: object, cy_type: str) -> object | None:
    """在当前 ``SBTarget`` DWARF 符号表中查找 Cy 类型名对应的 ``SBType``。"""

    if LLDB_MODULE is None or target is None:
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
        enum_val = getattr(LLDB_MODULE, basic_map[cy_type], None)  # noqa: B009
        if enum_val is not None:
            return getattr_call(target, "GetBasicType", enum_val)
    if cy_type == "str":
        return getattr_call(target, "FindFirstType", "cy_str_t")
    if cy_type.startswith("list[") and cy_type.endswith("]"):
        inner = cy_type[5:-1]
        storage = getattr_call(target, "FindFirstType", f"cy_list_storage[{inner}]")
        if storage is not None and bool(getattr_call(storage, "IsValid")):
            return getattr_call(storage, "GetPointerType")
    if cy_type.startswith("dict[") and cy_type.endswith("]"):
        inner = cy_type[5:-1]
        storage = getattr_call(target, "FindFirstType", f"cy_dict_storage[{inner}]")
        if storage is not None and bool(getattr_call(storage, "IsValid")):
            return getattr_call(storage, "GetPointerType")
    if cy_type.startswith("set[") and cy_type.endswith("]"):
        inner = cy_type[4:-1]
        storage = getattr_call(target, "FindFirstType", f"cy_set_storage[{inner}]")
        if storage is not None and bool(getattr_call(storage, "IsValid")):
            return getattr_call(storage, "GetPointerType")
    found = getattr_call(target, "FindFirstType", cy_type)
    if found is not None and bool(getattr_call(found, "IsValid")):
        return found
    return None
