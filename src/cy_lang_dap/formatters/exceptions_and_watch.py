"""Python-style exception interception (``cy_throw`` / ``cy_terminate``) and Cy Watch evaluator."""

from __future__ import annotations

import ast
import json
import struct
from collections.abc import Mapping
from pathlib import Path
from typing import cast

from cy_lang_dap.formatters.containers import (
    dict_active_entries,
    format_sbvalue_inline,
    list_active_elements,
    variant_active_member,
)
from cy_lang_dap.formatters.lldb_memory import (
    LLDB_MODULE,
    MAX_HASH_CAP,
    MAX_STR_BYTES,
    SESSION_STATE,
    child_signed,
    decode_cy_str_from_valobj,
    deref_if_pointer,
    getattr_call,
    int_from,
    read_process_bytes,
)

__all__: list[str] = [
    "configure_session",
    "eval_watch_json",
    "inspect_exception_json",
    "on_cy_throw_hit",
    "set_exception_filters",
]


def configure_session(
    manifest_path: str,
    break_on_raised: bool = False,
    break_on_uncaught: bool = True,
    callback_module: str = "lldb_formatters",
) -> None:
    """Load ``.cy-debug.json`` and install Cy exception hooks on the current LLDB target."""

    path = Path(manifest_path)
    if path.is_file():
        raw = cast(dict[str, object], json.loads(path.read_text(encoding="utf-8")))
        SESSION_STATE["manifest"] = raw
        raw_excs = raw.get("exceptions")
        SESSION_STATE["exceptions"] = (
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
        SESSION_STATE["globals_by_name"] = g_by_name
        raw_variants = raw.get("variants")
        SESSION_STATE["variants"] = (
            {str(k): [str(m) for m in v] for k, v in raw_variants.items() if isinstance(v, list)}
            if isinstance(raw_variants, Mapping)
            else {}
        )

    set_exception_filters(
        break_on_raised,
        break_on_uncaught,
        callback_module=callback_module,
    )


def set_exception_filters(
    break_on_raised: bool,
    break_on_uncaught: bool,
    *,
    callback_module: str = "lldb_formatters",
) -> None:
    """Dynamically update ``Raised Exceptions`` and ``Uncaught Exceptions`` breakpoint states."""

    SESSION_STATE["break_on_raised"] = bool(break_on_raised)
    SESSION_STATE["break_on_uncaught"] = bool(break_on_uncaught)
    if LLDB_MODULE is None:
        return
    target = getattr(LLDB_MODULE, "target", None)  # noqa: B009
    if target is None or not bool(getattr_call(target, "IsValid")):
        debugger = getattr(LLDB_MODULE, "debugger", None)  # noqa: B009
        target = getattr_call(debugger, "GetSelectedTarget") if debugger is not None else None
    if target is None or not bool(getattr_call(target, "IsValid")):
        return

    throw_bp_id = int_from(SESSION_STATE.get("throw_bp_id"), 0)
    if throw_bp_id == 0:
        bp = getattr_call(target, "BreakpointCreateByName", "cy_throw")
        if bp is not None and bool(getattr_call(bp, "IsValid")):
            _ = getattr_call(
                bp,
                "SetScriptCallbackFunction",
                f"{callback_module}.on_cy_throw_hit",
            )
            throw_bp_id = int_from(getattr_call(bp, "GetID"), 0)
            SESSION_STATE["throw_bp_id"] = throw_bp_id
    else:
        bp = getattr_call(target, "FindBreakpointByID", throw_bp_id)
    if bp is not None and bool(getattr_call(bp, "IsValid")):
        # Keep the cy_throw probe active whenever raised or uncaught is enabled to capture metadata.
        _ = getattr_call(bp, "SetEnabled", bool(break_on_raised or break_on_uncaught))

    term_ids = cast(list[int], SESSION_STATE.get("terminate_bp_ids") or [])
    if not term_ids:
        for sym in ("cy_terminate", "_ZSt9terminatev", "__cxa_call_unexpected"):
            tbp = getattr_call(target, "BreakpointCreateByName", sym)
            if tbp is not None and bool(getattr_call(tbp, "IsValid")):
                tid = int_from(getattr_call(tbp, "GetID"), 0)
                if tid > 0:
                    term_ids.append(tid)
        SESSION_STATE["terminate_bp_ids"] = term_ids

    for tid in term_ids:
        tbp = getattr_call(target, "FindBreakpointByID", tid)
        if tbp is not None and bool(getattr_call(tbp, "IsValid")):
            _ = getattr_call(tbp, "SetEnabled", bool(break_on_uncaught))


def on_cy_throw_hit(frame: object, _bp_loc: object, _internal_dict: object) -> bool:
    """Extract exception type/message at ``cy_throw`` entry and decide whether to stop."""

    reg = getattr_call(frame, "FindRegister", "arg1")
    if reg is None or not bool(getattr_call(reg, "IsValid")):
        reg = getattr_call(frame, "FindRegister", "x0")
    obj_addr = int_from(getattr_call(reg, "GetValueAsUnsigned", 0))
    thread = getattr_call(frame, "GetThread")
    proc = getattr_call(thread, "GetProcess") if thread is not None else None

    exc_name = "Exception"
    exc_msg = ""
    if proc is not None and obj_addr > 0:
        header = read_process_bytes(proc, obj_addr, 24)
        if header is not None and len(header) == 24:
            type_id, msg_ptr, msg_len = struct.unpack("<qQq", header)
            exc_map = cast(dict[int, str], SESSION_STATE.get("exceptions") or {})
            exc_name = exc_map.get(type_id, f"CyException({type_id})")
            if msg_ptr > 0 and 0 < msg_len <= MAX_STR_BYTES:
                raw_msg = read_process_bytes(proc, msg_ptr, msg_len)
                if raw_msg is not None:
                    exc_msg = raw_msg.decode("utf-8", errors="replace")

    SESSION_STATE["last_exception"] = {
        "exceptionId": exc_name,
        "description": exc_msg,
    }
    return bool(SESSION_STATE.get("break_on_raised", False))


def inspect_exception_json() -> str:
    """Return the latest intercepted Cy exception as a JSON marker line (or ``found=False``)."""

    recorded = SESSION_STATE.get("last_exception")
    if not isinstance(recorded, Mapping):
        payload: dict[str, object] = {"found": False}
    else:
        payload = {"found": True, **dict(cast(Mapping[str, object], recorded))}
    return "__CY_EXC__:" + json.dumps(payload, ensure_ascii=False)


class _CyEvalValue:
    """Intermediate value during Cy Watch evaluation (wrapping an ``SBValue`` or Python scalar)."""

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
        vtype = getattr_call(val, "GetType")
        tname = str(getattr_call(vtype, "GetName") or "").strip()
        if tname in {"cy_str_t", "struct cy_str_t", "const cy_str_t"}:
            return decode_cy_str_from_valobj(val) or ""
        if tname in {"bool", "_Bool"}:
            return bool(int_from(getattr_call(val, "GetValueAsUnsigned", 0)) & 1)
        if tname in {"float", "double", "float32", "float64"}:
            return float(str(getattr_call(val, "GetValue") or "0"))
        if tname.startswith("cy_variant"):
            resolved = variant_active_member(val)
            if resolved is not None and resolved[1] is not None:
                return _CyEvalValue(sbvalue=resolved[1], cy_type=resolved[0]).to_python_scalar()
            if resolved is not None and resolved[0] == "None":
                return None
        signed = getattr_call(val, "GetValueAsSigned", None)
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
            return (format_sbvalue_inline(self.sbvalue, 0), self.cy_type)
        return ("None", "None")


def _lookup_identifier_in_frame(frame: object, name: str) -> _CyEvalValue:
    var = getattr_call(frame, "FindVariable", name)
    if var is not None and bool(getattr_call(var, "IsValid")):
        raw_t = str(getattr_call(getattr_call(var, "GetType"), "GetName") or "")
        return _CyEvalValue(sbvalue=var, cy_type=raw_t)

    globals_map = cast(dict[str, dict[str, str]], SESSION_STATE.get("globals_by_name") or {})
    g_info = globals_map.get(name)
    thread = getattr_call(frame, "GetThread")
    proc = getattr_call(thread, "GetProcess") if thread is not None else None
    target = getattr_call(proc, "GetTarget") if proc is not None else None
    if g_info is not None and target is not None:
        gvar = getattr_call(target, "FindFirstGlobalVariable", g_info["symbol"])
        if gvar is not None and bool(getattr_call(gvar, "IsValid")):
            return _CyEvalValue(sbvalue=gvar, cy_type=g_info["cy_type"])
    raise NameError(f"未找到变量 '{name}'")


def _eval_attribute(receiver: _CyEvalValue, attr: str) -> _CyEvalValue:
    if receiver.sbvalue is None:
        raise AttributeError(f"'{receiver.cy_type}' 不支持属性 '.{attr}'")
    val = receiver.sbvalue
    tname = str(getattr_call(getattr_call(val, "GetType"), "GetName") or "").strip()
    if tname.startswith("cy_variant"):
        resolved = variant_active_member(val)
        if resolved is None or resolved[1] is None:
            raise AttributeError(f"variant 当前分支不支持属性 '.{attr}'")
        val = resolved[1]
    base = deref_if_pointer(val)
    raw_base = getattr_call(base, "GetNonSyntheticValue") or base
    child = getattr_call(raw_base, "GetChildMemberWithName", attr)
    if child is None or not bool(getattr_call(child, "IsValid")):
        raise AttributeError(f"类型 '{receiver.cy_type}' 没有字段 '{attr}'")
    ct = str(getattr_call(getattr_call(child, "GetType"), "GetName") or "")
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
    tname = str(getattr_call(getattr_call(val, "GetType"), "GetName") or "").strip()
    if tname in {"cy_str_t", "struct cy_str_t", "const cy_str_t"}:
        s = decode_cy_str_from_valobj(val) or ""
        if not isinstance(key_scalar, int):
            raise TypeError("str 下标必须为整数")
        return _CyEvalValue(scalar=s[key_scalar], has_scalar=True, cy_type="str")
    if tname.startswith("cy_list"):
        if not isinstance(key_scalar, int):
            raise TypeError("list 下标必须为整数")
        parsed = list_active_elements(val, MAX_HASH_CAP)
        if parsed is None:
            raise ValueError("list 尚未初始化")
        total_len, items = parsed
        idx = key_scalar + total_len if key_scalar < 0 else key_scalar
        if idx < 0 or idx >= len(items):
            raise IndexError(f"list 下标越界: {key_scalar}")
        elem = items[idx]
        et = str(getattr_call(getattr_call(elem, "GetType"), "GetName") or "")
        return _CyEvalValue(sbvalue=elem, cy_type=et)
    if tname.startswith("cy_dict"):
        parsed_d = dict_active_entries(val, MAX_HASH_CAP)
        if parsed_d is None:
            raise ValueError("dict 尚未初始化")
        for k_sb, v_sb in parsed_d[1]:
            if _CyEvalValue(sbvalue=k_sb).to_python_scalar() == key_scalar:
                vt = str(getattr_call(getattr_call(v_sb, "GetType"), "GetName") or "")
                return _CyEvalValue(sbvalue=v_sb, cy_type=vt)
        raise KeyError(f"dict 中不存在键 {key_scalar!r}")
    if tname.startswith("cy_tuple") or bool(
        getattr_call(getattr_call(val, "GetType"), "IsArrayType")
    ):
        if not isinstance(key_scalar, int):
            raise TypeError("下标必须为整数")
        raw = getattr_call(val, "GetNonSyntheticValue") or val
        count = int_from(getattr_call(raw, "GetNumChildren"), 0)
        idx = key_scalar + count if key_scalar < 0 else key_scalar
        if idx < 0 or idx >= count:
            raise IndexError(f"下标越界: {key_scalar}")
        elem = getattr_call(raw, "GetChildAtIndex", idx)
        et = str(getattr_call(getattr_call(elem, "GetType"), "GetName") or "")
        return _CyEvalValue(sbvalue=elem, cy_type=et)
    raise TypeError(f"类型 '{tname}' 不支持下标访问")


def _eval_len(target_val: _CyEvalValue) -> _CyEvalValue:
    if target_val.has_scalar and isinstance(target_val.scalar, str):
        return _CyEvalValue(scalar=len(target_val.scalar), has_scalar=True, cy_type="int64")
    val = target_val.sbvalue
    if val is None:
        raise TypeError("len() 目标无效")
    tname = str(getattr_call(getattr_call(val, "GetType"), "GetName") or "").strip()
    if tname in {"cy_str_t", "struct cy_str_t", "const cy_str_t"}:
        if decode_cy_str_from_valobj(val) is None:
            raise ValueError("str 尚未初始化")
        base = deref_if_pointer(val)
        return _CyEvalValue(scalar=child_signed(base, "len", 0), has_scalar=True, cy_type="int64")
    if tname.startswith(("cy_list", "cy_dict", "cy_set")):
        base = deref_if_pointer(val)
        return _CyEvalValue(scalar=child_signed(base, "len", 0), has_scalar=True, cy_type="int64")
    if tname.startswith("cy_tuple") or bool(
        getattr_call(getattr_call(val, "GetType"), "IsArrayType")
    ):
        raw = getattr_call(val, "GetNonSyntheticValue") or val
        n = int_from(getattr_call(raw, "GetNumChildren"), 0)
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
        if node.id in ("True", "False"):
            return _CyEvalValue(scalar=(node.id == "True"), has_scalar=True, cy_type="bool")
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
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            result_and = True
            for val_node in node.values:
                if not bool(_eval_ast(val_node, frame).to_python_scalar()):
                    result_and = False
                    break
            return _CyEvalValue(scalar=result_and, has_scalar=True, cy_type="bool")
        if isinstance(node.op, ast.Or):
            result_or = False
            for val_node in node.values:
                if bool(_eval_ast(val_node, frame).to_python_scalar()):
                    result_or = True
                    break
            return _CyEvalValue(scalar=result_or, has_scalar=True, cy_type="bool")
    if isinstance(node, ast.BinOp):
        left = _eval_ast(node.left, frame).to_python_scalar()
        right = _eval_ast(node.right, frame).to_python_scalar()
        if isinstance(node.op, ast.Add):
            if isinstance(left, str) and isinstance(right, str):
                return _CyEvalValue(scalar=left + right, has_scalar=True, cy_type="str")
            if isinstance(left, (int, float)) and isinstance(right, (int, float)):
                return _CyEvalValue(scalar=left + right, has_scalar=True)
            raise TypeError("不支持不同类型的 '+' 运算")
        if isinstance(node.op, ast.Sub) and isinstance(left, (int, float)) and isinstance(
            right, (int, float)
        ):
            return _CyEvalValue(scalar=left - right, has_scalar=True)
        if isinstance(node.op, ast.Mult) and isinstance(left, (int, float)) and isinstance(
            right, (int, float)
        ):
            return _CyEvalValue(scalar=left * right, has_scalar=True)
        if isinstance(node.op, ast.Div) and isinstance(left, (int, float)) and isinstance(
            right, (int, float)
        ):
            return _CyEvalValue(scalar=left / right, has_scalar=True, cy_type="float64")
        if isinstance(node.op, ast.FloorDiv) and isinstance(left, int) and isinstance(right, int):
            return _CyEvalValue(scalar=left // right, has_scalar=True)
        if isinstance(node.op, ast.Mod) and isinstance(left, int) and isinstance(right, int):
            return _CyEvalValue(scalar=left % right, has_scalar=True)
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        lhs = _eval_ast(node.left, frame).to_python_scalar()
        rhs = _eval_ast(node.comparators[0], frame).to_python_scalar()
        op = node.ops[0]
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
    """Evaluate a read-only Cy expression on the selected ``lldb.frame`` and return JSON."""

    if LLDB_MODULE is None:
        return "__CY_EVAL__:" + json.dumps({"ok": False, "error": "LLDB runtime unavailable"})
    frame = getattr(LLDB_MODULE, "frame", None)  # noqa: B009
    if frame is None or not bool(getattr_call(frame, "IsValid")):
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
