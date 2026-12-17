"""Load ``.cy-debug.json`` sidecar manifests and map stack frames, variables, and types."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, cast

__all__: list[str] = [
    "ClassDebugMeta",
    "FieldDebugMeta",
    "FunctionDebugMeta",
    "GlobalDebugMeta",
    "LoadedDebugManifest",
    "clean_dwarf_type_to_cy",
    "is_hidden_runtime_symbol",
    "is_hidden_variable_name",
    "load_debug_manifest",
    "normalize_abi_symbol",
]

_HIDDEN_SYMBOL_PREFIXES: Final[tuple[str, ...]] = (
    "_dyld",
    "dyld",
    "__cxa_",
    "_Unwind_",
    "__gxx_personality",
    "cy_throw",
    "cy_rethrow",
    "cy_terminate",
    "cy_eh_",
    "cy_cleanup_stack_",
    "cy_begin_catch",
    "cy_end_catch",
    "cy_caught_exception_",
    "std__std_raw_list_",
    "std__std_raw_dict_",
    "std__std_raw_set_",
    "std__str__",
    "std_raw_list_",
    "std_raw_dict_",
    "std_raw_set_",
    "__std_td_",
    "cy_panic_",
    "std::terminate",
    "__pthread_",
    "_pthread_",
)

_HIDDEN_EXACT_SYMBOLS: Final[frozenset[str]] = frozenset(
    {
        "start",
        "_start",
        "abort",
        "__abort",
        "__kill",
        "__pthread_kill",
    }
)

_CY_COMPOSITE_RE: Final[re.Pattern[str]] = re.compile(
    r"^cy_(tuple|variant|vref)\[(.*)\]\s*\*?$"
)


def normalize_abi_symbol(raw_name: str) -> str:
    """Strip module backtick prefixes, trailing parameter signatures, and macOS leading ``_``."""

    name = raw_name.strip()
    if "`" in name:
        name = name.split("`", 1)[1]
    if "(" in name:
        name = name.split("(", 1)[0].strip()
    if " + " in name:
        name = name.split(" + ", 1)[0].strip()
    return name


def is_hidden_runtime_symbol(raw_name: str) -> bool:
    """Return whether a low-level frame symbol is C/C++/runtime boilerplate to hide from users."""

    sym = normalize_abi_symbol(raw_name)
    stripped = sym[1:] if sym.startswith("_") and not sym.startswith("__cy_") else sym
    if sym in _HIDDEN_EXACT_SYMBOLS or stripped in _HIDDEN_EXACT_SYMBOLS:
        return True
    for candidate in (sym, stripped):
        if any(candidate.startswith(prefix) for prefix in _HIDDEN_SYMBOL_PREFIXES):
            return True
    return False


def is_hidden_variable_name(name: str) -> bool:
    """Return whether a local or global variable name is a compiler-synthesized temporary."""

    clean = name.strip()
    if not clean:
        return True
    if clean.startswith("__cy_") or clean.startswith("__dbg_"):
        return True
    return clean.startswith("%")


def clean_dwarf_type_to_cy(raw_type: str) -> str:
    """Fallback mapping from DWARF type spellings to Cy type names when locals metadata misses."""

    text = raw_type.strip()
    if not text:
        return "unknown"
    changed = True
    while changed:
        changed = False
        for prefix in ("const ", "struct ", "class "):
            if text.startswith(prefix):
                text = text[len(prefix) :].strip()
                changed = True
    if text in {"_Bool", "bool"}:
        return "bool"
    if text in {"long", "long long", "int64_t", "int64"}:
        return "int64"
    if text in {"unsigned long", "unsigned long long", "uint64_t", "uint64"}:
        return "uint64"
    if text in {"int", "int32_t", "int32"}:
        return "int32"
    if text in {"unsigned int", "uint32_t", "uint32"}:
        return "uint32"
    if text in {"short", "int16_t", "int16"}:
        return "int16"
    if text in {"unsigned short", "uint16_t", "uint16"}:
        return "uint16"
    if text in {"signed char", "int8_t", "int8"}:
        return "int8"
    if text in {"unsigned char", "uint8_t", "uint8"}:
        return "uint8"
    if text in {"double", "float64"}:
        return "float64"
    if text in {"float", "float32"}:
        return "float32"

    match = _CY_COMPOSITE_RE.match(text)
    if match:
        kind, inner = match.group(1), match.group(2)
        if kind == "variant":
            return inner
        return f"{kind}[{inner}]"

    if text.endswith("*"):
        base = text[:-1].strip()
        if base and base != "void":
            return f"ref[{clean_dwarf_type_to_cy(base)}]"
        return "uref"
    return text


@dataclass(frozen=True, slots=True)
class FieldDebugMeta:
    """Describe a single field name and Cy type of a class instance."""

    name: str
    cy_type: str


@dataclass(frozen=True, slots=True)
class ClassDebugMeta:
    """Describe the inheritance chain and ordered fields of a Cy class."""

    name: str
    bases: tuple[str, ...]
    fields: tuple[FieldDebugMeta, ...]


@dataclass(frozen=True, slots=True)
class GlobalDebugMeta:
    """Describe a single module-level global variable."""

    name: str
    symbol: str
    cy_type: str


@dataclass(frozen=True, slots=True)
class FunctionDebugMeta:
    """Describe debug mapping metadata for a single compiled Cy function."""

    abi_name: str
    display_name: str
    source_path: str | None
    line: int
    is_internal: bool
    is_entrypoint: bool
    owner_type_name: str | None
    return_type: str
    params: tuple[str, ...]
    locals: Mapping[str, str]


@dataclass(frozen=True, slots=True)
class LoadedDebugManifest:
    """Fast in-memory query view over a ``.cy-debug.json`` sidecar manifest."""

    manifest_path: Path | None
    entry_source_path: str
    functions_by_abi: Mapping[str, FunctionDebugMeta]
    globals_by_symbol: Mapping[str, GlobalDebugMeta]
    globals_by_name: Mapping[str, GlobalDebugMeta]
    classes: Mapping[str, ClassDebugMeta]
    variants: Mapping[str, tuple[str, ...]]
    exceptions_by_type_id: Mapping[int, str]
    functions_by_display: Mapping[str, FunctionDebugMeta] = field(default_factory=dict)

    @classmethod
    def empty(cls, entry_source_path: str = "") -> LoadedDebugManifest:
        """Return an empty fallback manifest instance."""

        return cls(
            manifest_path=None,
            entry_source_path=entry_source_path,
            functions_by_abi={},
            globals_by_symbol={},
            globals_by_name={},
            classes={},
            variants={},
            exceptions_by_type_id={},
        )

    def lookup_function(self, raw_frame_name: str) -> FunctionDebugMeta | None:
        """Look up ``FunctionDebugMeta`` by raw LLDB stack frame symbol name."""

        sym = normalize_abi_symbol(raw_frame_name)
        direct = self.functions_by_abi.get(sym)
        if direct is not None:
            return direct
        if sym.startswith("_"):
            stripped = self.functions_by_abi.get(sym[1:])
            if stripped is not None:
                return stripped
        return self.functions_by_display.get(sym)

    def classify_frame(
        self,
        raw_frame_name: str,
        source_path: str | None,
    ) -> tuple[str, bool]:
        """Return ``(purified_display_name, should_hide_frame)``."""

        if is_hidden_runtime_symbol(raw_frame_name):
            return (normalize_abi_symbol(raw_frame_name), True)
        meta = self.lookup_function(raw_frame_name)
        if meta is not None:
            return (meta.display_name, meta.is_internal)
        sym = normalize_abi_symbol(raw_frame_name)
        if sym.startswith("__cy_") or sym.startswith("___cy_"):
            return (sym, True)
        # Hide frames with no .cy source and not in the user manifest as runtime/entry frames.
        if not source_path or not source_path.endswith(".cy"):
            return (sym, True)
        return (sym, False)

    def resolve_variable_type(
        self,
        raw_frame_name: str | None,
        var_name: str,
        raw_dwarf_type: str,
        *,
        is_global: bool = False,
    ) -> str:
        """Return the source-level Cy type name using function locals metadata and DWARF type."""

        if is_global:
            g_meta = self.globals_by_name.get(var_name) or self.globals_by_symbol.get(
                var_name
            )
            if g_meta is not None:
                return g_meta.cy_type
        if raw_frame_name:
            fn_meta = self.lookup_function(raw_frame_name)
            if fn_meta is not None and var_name in fn_meta.locals:
                return fn_meta.locals[var_name]
        return clean_dwarf_type_to_cy(raw_dwarf_type)


def load_debug_manifest(manifest_path: Path) -> LoadedDebugManifest:
    """Read and parse a ``.cy-debug.json`` sidecar file from disk."""

    raw = cast(
        dict[str, object],
        json.loads(manifest_path.read_text(encoding="utf-8")),
    )
    entry_source = str(raw.get("entry_source_path", ""))

    functions_by_abi: dict[str, FunctionDebugMeta] = {}
    raw_funcs = raw.get("functions")
    if isinstance(raw_funcs, Mapping):
        for abi_key, item in raw_funcs.items():
            if not isinstance(item, Mapping):
                continue
            item_map = cast(Mapping[str, object], item)
            raw_locals = item_map.get("locals")
            locals_map = (
                {str(k): str(v) for k, v in raw_locals.items()}
                if isinstance(raw_locals, Mapping)
                else {}
            )
            raw_params = item_map.get("params")
            params = (
                tuple(str(p) for p in raw_params)
                if isinstance(raw_params, list)
                else ()
            )
            line_val = item_map.get("line", 0)
            src_val = item_map.get("source_path")
            owner_val = item_map.get("owner_type_name")
            meta = FunctionDebugMeta(
                abi_name=str(item_map.get("abi_name", abi_key)),
                display_name=str(item_map.get("display_name", abi_key)),
                source_path=str(src_val) if isinstance(src_val, str) else None,
                line=line_val if isinstance(line_val, int) else 0,
                is_internal=bool(item_map.get("is_internal", False)),
                is_entrypoint=bool(item_map.get("is_entrypoint", False)),
                owner_type_name=str(owner_val) if isinstance(owner_val, str) else None,
                return_type=str(item_map.get("return_type", "None")),
                params=params,
                locals=locals_map,
            )
            functions_by_abi[meta.abi_name] = meta

    globals_by_symbol: dict[str, GlobalDebugMeta] = {}
    globals_by_name: dict[str, GlobalDebugMeta] = {}
    raw_globals = raw.get("globals")
    if isinstance(raw_globals, Mapping):
        for sym_key, item in raw_globals.items():
            if not isinstance(item, Mapping):
                continue
            item_map = cast(Mapping[str, object], item)
            g_meta = GlobalDebugMeta(
                name=str(item_map.get("name", sym_key)),
                symbol=str(item_map.get("symbol", sym_key)),
                cy_type=str(item_map.get("cy_type", "unknown")),
            )
            globals_by_symbol[g_meta.symbol] = g_meta
            globals_by_name[g_meta.name] = g_meta

    classes: dict[str, ClassDebugMeta] = {}
    raw_classes = raw.get("classes")
    if isinstance(raw_classes, Mapping):
        for cls_key, item in raw_classes.items():
            if not isinstance(item, Mapping):
                continue
            item_map = cast(Mapping[str, object], item)
            raw_bases = item_map.get("bases")
            bases = (
                tuple(str(b) for b in raw_bases)
                if isinstance(raw_bases, list)
                else ()
            )
            raw_fields = item_map.get("fields")
            fields: list[FieldDebugMeta] = []
            if isinstance(raw_fields, list):
                for f_item in raw_fields:
                    if isinstance(f_item, Mapping):
                        f_map = cast(Mapping[str, object], f_item)
                        fields.append(
                            FieldDebugMeta(
                                name=str(f_map.get("name", "")),
                                cy_type=str(f_map.get("cy_type", "unknown")),
                            )
                        )
            classes[str(cls_key)] = ClassDebugMeta(
                name=str(item_map.get("name", cls_key)),
                bases=bases,
                fields=tuple(fields),
            )

    variants: dict[str, tuple[str, ...]] = {}
    raw_variants = raw.get("variants")
    if isinstance(raw_variants, Mapping):
        for v_key, members in raw_variants.items():
            if isinstance(members, list):
                variants[str(v_key)] = tuple(str(m) for m in members)

    exceptions_by_type_id: dict[int, str] = {}
    raw_excs = raw.get("exceptions")
    if isinstance(raw_excs, Mapping):
        for tid_str, exc_name in raw_excs.items():
            try:
                exceptions_by_type_id[int(str(tid_str))] = str(exc_name)
            except ValueError:
                continue

    functions_by_display: dict[str, FunctionDebugMeta] = {}
    ambiguous_displays: set[str] = set()
    for meta in functions_by_abi.values():
        display = meta.display_name
        if display in ambiguous_displays:
            continue
        if display in functions_by_display:
            del functions_by_display[display]
            ambiguous_displays.add(display)
        else:
            functions_by_display[display] = meta

    return LoadedDebugManifest(
        manifest_path=manifest_path.resolve(),
        entry_source_path=entry_source,
        functions_by_abi=functions_by_abi,
        globals_by_symbol=globals_by_symbol,
        globals_by_name=globals_by_name,
        classes=classes,
        variants=variants,
        exceptions_by_type_id=exceptions_by_type_id,
        functions_by_display=functions_by_display,
    )
