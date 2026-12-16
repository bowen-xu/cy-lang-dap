"""Low-level helpers for LLDB ``SBValue`` / ``SBProcess`` memory reads and session state."""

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
    "is_cy_dict_type_name",
    "is_cy_list_type_name",
    "is_cy_set_type_name",
    "is_cy_str_type_name",
    "new_sb_error",
    "normalize_dwarf_type_name",
    "process_of",
    "read_process_bytes",
    "resolve_cy_type_to_sbtype",
    "split_top_level_pipes",
    "target_of",
    "unwrapped_cy_type_name",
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
    """Safely invoke a method on a dynamic ``lldb.SB*`` handle."""

    fn = getattr(target, method_name, None)  # noqa: B009
    if callable(fn):
        return fn(*args)
    return None


def new_sb_error() -> object:
    """Create a new ``lldb.SBError`` instance (returns ``None`` in offline unit tests)."""

    if LLDB_MODULE is None:
        return None
    return getattr_call(LLDB_MODULE, "SBError")


def read_process_bytes(process: object, address: int, size: int) -> bytes | None:
    """Safely read a byte slice from a debuggee virtual address."""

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
    """Narrow a dynamic return value to an integer."""

    if isinstance(raw, int):
        return raw
    return default


def deref_if_pointer(valobj: object) -> object:
    """Dereference non-null pointer ``SBValue``s and strip synthetic wrappers to read raw fields."""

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
    """Read a signed integer field from a struct ``SBValue``."""

    child = getattr_call(struct_val, "GetChildMemberWithName", name)
    if child is None or not bool(getattr_call(child, "IsValid")):
        return default
    raw = getattr_call(child, "GetValueAsSigned", default)
    return raw if isinstance(raw, int) else default


def child_unsigned(struct_val: object, name: str, default: int = 0) -> int:
    """Read an unsigned integer field or pointer address from a struct ``SBValue``."""

    child = getattr_call(struct_val, "GetChildMemberWithName", name)
    if child is None or not bool(getattr_call(child, "IsValid")):
        return default
    raw = getattr_call(child, "GetValueAsUnsigned", default)
    return raw if isinstance(raw, int) else default


def process_of(valobj: object) -> object | None:
    """Return the ``SBProcess`` associated with an ``SBValue``."""

    return getattr_call(valobj, "GetProcess")


def target_of(valobj: object) -> object | None:
    """Return the ``SBTarget`` associated with an ``SBValue``."""

    return getattr_call(valobj, "GetTarget")


def normalize_dwarf_type_name(raw_name: str) -> str:
    """Strip leading C-style ``const``/``struct``/``class`` qualifiers from a DWARF type name."""

    name = raw_name.strip()
    changed = True
    while changed:
        changed = False
        for prefix in ("const ", "struct ", "class "):
            if name.startswith(prefix):
                name = name[len(prefix) :].strip()
                changed = True
    return name


def is_cy_str_type_name(type_name: str) -> bool:
    """Return whether a DWARF type name denotes Cy's stdlib ``str`` class."""

    return normalize_dwarf_type_name(type_name) == "str"


def is_cy_list_type_name(type_name: str) -> bool:
    """Return whether a DWARF type name denotes an instantiated stdlib ``list[T]`` class."""

    clean = normalize_dwarf_type_name(type_name)
    return clean.startswith("list[") and clean.endswith("]")


def is_cy_dict_type_name(type_name: str) -> bool:
    """Return whether a DWARF type name denotes an instantiated stdlib ``dict[K, V]`` class."""

    clean = normalize_dwarf_type_name(type_name)
    return clean.startswith("dict[") and clean.endswith("]")


def is_cy_set_type_name(type_name: str) -> bool:
    """Return whether a DWARF type name denotes an instantiated stdlib ``set[T]`` class."""

    clean = normalize_dwarf_type_name(type_name)
    return clean.startswith("set[") and clean.endswith("]")


def unwrapped_cy_type_name(valobj: object) -> str:
    """Return the normalized DWARF type name, unwrapping ``ref[...]`` / ``cref[...]`` pointers."""

    vtype = getattr_call(valobj, "GetType")
    raw_name = str(getattr_call(vtype, "GetName") or "").strip()
    clean = normalize_dwarf_type_name(raw_name)
    if bool(getattr_call(vtype, "IsPointerType")) and (
        clean.startswith(("ref[", "cref[")) or clean.endswith("*")
    ):
        pointee = getattr_call(vtype, "GetPointeeType")
        if pointee is not None and bool(getattr_call(pointee, "IsValid")):
            pointee_name = str(getattr_call(pointee, "GetName") or "").strip()
            if pointee_name:
                return normalize_dwarf_type_name(pointee_name)
    return clean


def decode_cy_str_from_valobj(valobj: object) -> str | None:
    """Read and decode UTF-8 text from stdlib ``str { data, len }``."""

    base = deref_if_pointer(valobj)
    data_ptr = child_unsigned(base, "data", 0)
    length = child_signed(base, "len", -1)
    if length == 0:
        return ""
    if length < 0 or length > 1_000_000 or data_ptr == 0:
        return None
    proc = process_of(base)
    if proc is None:
        return None
    read_len = min(length, MAX_STR_BYTES)
    raw = read_process_bytes(proc, data_ptr, read_len)
    if raw is None:
        return None
    text = raw.decode("utf-8", errors="replace")
    if length > read_len:
        text += "..."
    return text


def split_top_level_pipes(inner: str) -> list[str]:
    """Split branch type names of ``cy_variant[T1 | T2]`` at top-level ``|`` delimiters."""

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
    """Look up the DWARF ``SBType`` for a Cy type name in the current ``SBTarget``."""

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
    found = getattr_call(target, "FindFirstType", cy_type)
    if found is not None and bool(getattr_call(found, "IsValid")):
        return found
    if cy_type.startswith(("tuple[", "vref[", "variant[")):
        prefixed = getattr_call(target, "FindFirstType", f"cy_{cy_type}")
        if prefixed is not None and bool(getattr_call(prefixed, "IsValid")):
            return prefixed
    return None
