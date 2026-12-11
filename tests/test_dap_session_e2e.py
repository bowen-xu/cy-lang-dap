"""Cy DAP 清单净化单测与驱动真实 ``cyc build -g`` + ``lldb-dap`` 的端到端调试会话测试。"""

from __future__ import annotations

import errno
import io
import json
import os
import pty
import queue
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import BinaryIO, cast

from cy_lang_dap import (
    CyDebugAdapterServer,
    clean_dwarf_type_to_cy,
    encode_dap_message,
    is_hidden_runtime_symbol,
    is_hidden_variable_name,
    load_debug_manifest,
    read_dap_message,
    write_dap_message,
)
from cy_lang_dap.launcher import LLDB_CLEAR_SEQUENCE, inject_no_redirect_stdio_flag


class _DapTestClient:
    """驱动 ``python -m cy_lang_dap --stdio`` 子进程的轻量测试客户端。"""

    proc: subprocess.Popen[bytes]
    _seq: int
    _responses: dict[int, dict[str, object]]
    _events: queue.Queue[dict[str, object]]
    _cond: threading.Condition
    terminal_children: list[subprocess.Popen[bytes]]
    last_run_in_terminal: dict[str, object]
    all_events: list[dict[str, object]]
    pty_output: bytearray
    _use_pty: bool
    _pty_masters: list[int]

    def __init__(self, *, use_pty: bool = False) -> None:
        dap_root = Path(__file__).resolve().parents[1]
        repo_root = dap_root.parent
        env = {
            "PATH": "/opt/homebrew/opt/llvm/bin:/opt/homebrew/bin:/usr/bin:/bin",
            "PYTHONPATH": f"{dap_root / 'src'}:{repo_root}",
            "HOME": str(Path.home()),
        }
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "cy_lang_dap", "--stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(repo_root),
            env=env,
        )
        self._seq = 1
        self._responses = {}
        self._events = queue.Queue()
        self._cond = threading.Condition()
        self.terminal_children = []
        self.last_run_in_terminal = {}
        self.all_events = []
        self.pty_output = bytearray()
        self._use_pty = use_pty
        self._pty_masters = []
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self) -> None:
        assert self.proc.stdout is not None
        stream = cast(BinaryIO, self.proc.stdout)
        while True:
            msg = read_dap_message(stream)
            if msg is None:
                break
            if msg.get("type") == "response":
                rseq = msg.get("request_seq")
                if isinstance(rseq, int):
                    with self._cond:
                        self._responses[rseq] = msg
                        self._cond.notify_all()
            elif msg.get("type") == "event":
                self.all_events.append(msg)
                self._events.put(msg)
            elif msg.get("type") == "request" and msg.get("command") == "runInTerminal":
                self._handle_run_in_terminal(msg)

    def _handle_run_in_terminal(self, req: Mapping[str, object]) -> None:
        assert self.proc.stdin is not None
        raw_args = req.get("arguments")
        args_map = cast(Mapping[str, object], raw_args) if isinstance(raw_args, Mapping) else {}
        self.last_run_in_terminal = dict(args_map)
        cmd_list = [str(x) for x in cast(list[object], args_map.get("args", []))]
        cwd = str(args_map.get("cwd") or Path.cwd())
        if self._use_pty and os.name != "nt":
            master_fd, slave_fd = pty.openpty()
            self._pty_masters.append(master_fd)
            echoed = f"(cylang) user@host % /usr/bin/env {' '.join(cmd_list)}\r\n".encode()
            self.pty_output.extend(echoed)
            child_env = dict(os.environ)
            child_env["TERM"] = "xterm-256color"
            child = subprocess.Popen(
                cmd_list,
                cwd=cwd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=child_env,
                close_fds=True,
            )
            os.close(slave_fd)

            def _drain_pty(fd: int) -> None:
                while True:
                    try:
                        data = os.read(fd, 4096)
                    except OSError as err:
                        if err.errno in (errno.EIO, errno.EBADF):
                            break
                        break
                    if not data:
                        break
                    self.pty_output.extend(data)

            threading.Thread(target=_drain_pty, args=(master_fd,), daemon=True).start()
        else:
            child = subprocess.Popen(
                cmd_list,
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        self.terminal_children.append(child)
        seq = self._seq
        self._seq += 1
        write_dap_message(
            cast(BinaryIO, self.proc.stdin),
            {
                "seq": seq,
                "type": "response",
                "request_seq": req.get("seq", 0),
                "success": True,
                "command": "runInTerminal",
                "body": {"shellProcessId": child.pid},
            },
        )

    def send(self, command: str, arguments: Mapping[str, object] | None = None) -> int:
        assert self.proc.stdin is not None
        seq = self._seq
        self._seq += 1
        write_dap_message(
            cast(BinaryIO, self.proc.stdin),
            {
                "seq": seq,
                "type": "request",
                "command": command,
                "arguments": dict(arguments or {}),
            },
        )
        return seq

    def wait_response(self, req_seq: int, timeout: float = 20.0) -> dict[str, object]:
        deadline = time.monotonic() + timeout
        with self._cond:
            while req_seq not in self._responses:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"Timed out waiting for response to seq={req_seq}")
                _ = self._cond.wait(timeout=rem)
            return self._responses.pop(req_seq)

    def request(
        self,
        command: str,
        arguments: Mapping[str, object] | None = None,
        *,
        timeout: float = 20.0,
    ) -> dict[str, object]:
        seq = self.send(command, arguments)
        return self.wait_response(seq, timeout=timeout)

    def wait_event(self, event_name: str, timeout: float = 20.0) -> dict[str, object]:
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"Timed out waiting for event {event_name!r}")
            try:
                ev = self._events.get(timeout=rem)
            except queue.Empty as err:
                raise TimeoutError(f"Timed out waiting for event {event_name!r}") from err
            if ev.get("event") == event_name:
                return ev

    def close(self) -> None:
        if self.proc.poll() is None:
            try:
                _ = self.request("disconnect", {}, timeout=3.0)
            except (OSError, TimeoutError):
                pass
            try:
                _ = self.proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        for child in self.terminal_children:
            if child.poll() is None:
                child.kill()
        for fd in self._pty_masters:
            try:
                os.close(fd)
            except OSError:
                pass


def test_inject_no_redirect_stdio_flag_preserves_explicit_stdio() -> None:
    """验证 ``inject_no_redirect_stdio_flag`` 仅在未指定 ``--stdio`` 时注入 ``--stdio ::``。"""

    raw = [
        "/opt/homebrew/opt/llvm/bin/lldb-dap",
        "--comm-file",
        "/tmp/fifo",
        "--launch-target",
        "/tmp/app",
        "--arg1",
    ]
    assert inject_no_redirect_stdio_flag(raw) == [
        "/opt/homebrew/opt/llvm/bin/lldb-dap",
        "--comm-file",
        "/tmp/fifo",
        "--stdio",
        "::",
        "--launch-target",
        "/tmp/app",
        "--arg1",
    ]
    explicit = [
        "/opt/homebrew/opt/llvm/bin/lldb-dap",
        "--comm-file",
        "/tmp/fifo",
        "--stdio",
        "/dev/null::",
        "--launch-target",
        "/tmp/app",
    ]
    assert inject_no_redirect_stdio_flag(explicit) == explicit


def test_manifest_purification_rules(tmp_path: Path) -> None:
    """验证栈帧隐藏、函数可读名还原、隐藏变量过滤与 DWARF 类型净化规则。"""

    manifest_file = tmp_path / "app.cy-debug.json"
    _ = manifest_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "entry_source_path": str(tmp_path / "app.cy"),
                "object_paths": [],
                "functions": {
                    "Point__move": {
                        "abi_name": "Point__move",
                        "display_name": "Point.move",
                        "source_path": str(tmp_path / "app.cy"),
                        "line": 8,
                        "is_internal": False,
                        "is_entrypoint": False,
                        "owner_type_name": "Point",
                        "return_type": "int64",
                        "params": ["self", "dx"],
                        "locals": {"self": "Point", "dx": "int64"},
                    },
                    "__cy_module_deinit": {
                        "abi_name": "__cy_module_deinit",
                        "display_name": "__cy_module_deinit",
                        "source_path": None,
                        "line": 0,
                        "is_internal": True,
                        "is_entrypoint": False,
                        "owner_type_name": None,
                        "return_type": "None",
                        "params": [],
                        "locals": {},
                    },
                },
                "globals": {},
                "classes": {},
                "variants": {"int64 | str": ["int64", "str"]},
                "exceptions": {"12345": "ValueError"},
            }
        ),
        encoding="utf-8",
    )
    loaded = load_debug_manifest(manifest_file)
    assert loaded.classify_frame("_Point__move", str(tmp_path / "app.cy")) == (
        "Point.move",
        False,
    )
    assert loaded.classify_frame("__cy_module_deinit", None)[1] is True
    assert is_hidden_runtime_symbol("cy_throw") is True
    assert is_hidden_runtime_symbol("_dyld_start") is True
    assert is_hidden_variable_name("__dbg_self") is True
    assert is_hidden_variable_name("__cy_eh_slot") is True
    assert is_hidden_variable_name("total") is False
    assert clean_dwarf_type_to_cy("cy_str_t") == "str"
    assert clean_dwarf_type_to_cy("cy_list[int64]") == "list[int64]"
    assert clean_dwarf_type_to_cy("cy_variant[int64 | str]") == "int64 | str"


def test_launch_compile_error_terminates_cleanly(tmp_path: Path) -> None:
    """当目标 ``.cy`` 存在编译错误时，``launch`` 应输出清晰诊断并优雅终止。"""

    bad_cy = tmp_path / "broken.cy"
    _ = bad_cy.write_text("def main() -> int64:\n    return unknown_var\n", encoding="utf-8")

    req_bytes = b"".join(
        [
            encode_dap_message(
                {
                    "seq": 1,
                    "type": "request",
                    "command": "initialize",
                    "arguments": {"adapterID": "cy"},
                }
            ),
            encode_dap_message(
                {
                    "seq": 2,
                    "type": "request",
                    "command": "launch",
                    "arguments": {"program": str(bad_cy)},
                }
            ),
            encode_dap_message(
                {
                    "seq": 3,
                    "type": "request",
                    "command": "disconnect",
                    "arguments": {},
                }
            ),
        ]
    )
    reader = io.BytesIO(req_bytes)
    writer = io.BytesIO()
    server = CyDebugAdapterServer()
    server.serve_streams(reader, writer)

    buf = io.BytesIO(writer.getvalue())
    msgs: list[dict[str, object]] = []
    while (m := read_dap_message(buf)) is not None:
        msgs.append(m)

    launch_resp = next(m for m in msgs if m.get("command") == "launch")
    assert launch_resp["success"] is False
    assert "unknown_var" in str(launch_resp.get("message", ""))
    assert any(m.get("event") == "terminated" for m in msgs)


def _ptrace_blocked(err_text: str) -> bool:
    lowered = err_text.lower()
    return (
        "attach failed" in lowered
        or "lost connection" in lowered
        or "operation not permitted" in lowered
    )


def test_e2e_dap_variables_watch_stepping_and_containers(tmp_path: Path) -> None:
    """端到端驱动真实 ``cy-lang-dap`` 会话：验证栈净化、变量树展开、Watch 求值与单步。"""

    demo_cy = tmp_path / "debug_target.cy"
    _ = demo_cy.write_text(
        """\
class Point:
    x: int64
    y: int64

    def __init__(self, x: int64, y: int64) -> None:
        self.x = x
        self.y = y

    def shifted(self, dx: int64) -> int64:
        nx: int64 = self.x + dx
        return nx


def inspect_all(seed: int64) -> int64:
    flag: bool = True
    greeting: str = "hi-cy"
    nums: list[int64] = [10, 20, 30]
    scores: dict[str, int64] = {"alice": 95, "bob": 88}
    choice: int64 | str = "branch-ok"
    pt = Point(seed, seed * 3)
    res = pt.shifted(4)
    final_sum = res + nums[1]
    return final_sum


def main() -> int64:
    ans = inspect_all(5)
    if ans == 29:
        return 0
    return 1
""",
        encoding="utf-8",
    )

    client = _DapTestClient()
    try:
        init_resp = client.request("initialize", {"adapterID": "cy"})
        assert init_resp["success"] is True
        _ = client.wait_event("initialized")

        bp_resp = client.request(
            "setBreakpoints",
            {
                "source": {"path": str(demo_cy)},
                "breakpoints": [{"line": 11}, {"line": 22}],
            },
        )
        assert bp_resp["success"] is True
        _ = client.request("setExceptionBreakpoints", {"filters": ["uncaught"]})

        launch_seq = client.send(
            "launch",
            {
                "program": str(demo_cy),
                "console": "internalConsole",
                "buildCacheDir": str(tmp_path / ".cache"),
            },
        )
        cfg_resp = client.request("configurationDone", {})
        assert cfg_resp["success"] is True
        launch_resp = client.wait_response(launch_seq)
        if not bool(launch_resp.get("success", False)):
            if _ptrace_blocked(str(launch_resp.get("message", ""))):
                return
            raise AssertionError(f"launch failed: {launch_resp}")

        # 第 1 次命中断点：Point.shifted 第 11 行 (return nx)
        stopped1 = client.wait_event("stopped")
        tid = int(cast(dict[str, object], stopped1["body"])["threadId"])  # pyright: ignore[reportArgumentType]

        st1 = client.request("stackTrace", {"threadId": tid})
        frames1 = cast(list[dict[str, object]], cast(dict[str, object], st1["body"])["stackFrames"])
        frame_names1 = [str(f["name"]) for f in frames1]
        assert frame_names1[0] == "Point.shifted"
        assert "inspect_all" in frame_names1
        assert not any(name.startswith(("_dyld", "__cy_", "cy_")) for name in frame_names1)

        top_fid1 = int(cast(int, frames1[0]["id"]))
        scopes1 = client.request("scopes", {"frameId": top_fid1})
        scope_list1 = cast(
            list[dict[str, object]],
            cast(dict[str, object], scopes1["body"])["scopes"],
        )
        scope_names1 = [str(s["name"]) for s in scope_list1]
        assert "Locals" in scope_names1
        assert not any("Register" in s for s in scope_names1)

        locals_ref1 = next(
            int(cast(int, s["variablesReference"]))
            for s in scope_list1
            if s["name"] == "Locals"
        )
        vars1_resp = client.request("variables", {"variablesReference": locals_ref1})
        vars1 = {
            str(v["name"]): v
            for v in cast(
                list[dict[str, object]],
                cast(dict[str, object], vars1_resp["body"])["variables"],
            )
        }
        assert "nx" in vars1 and vars1["nx"]["type"] == "int64" and vars1["nx"]["value"] == "9"
        assert "self" in vars1 and vars1["self"]["type"] == "Point"
        assert not any(k.startswith(("__dbg_", "__cy_")) for k in vars1)

        # Watch 求值 self.x 与 nx + 1
        eval_self_x = client.request(
            "evaluate",
            {"expression": "self.x", "frameId": top_fid1, "context": "watch"},
        )
        assert eval_self_x["success"] is True
        assert cast(dict[str, object], eval_self_x["body"])["result"] == "5"

        # setVariable 动态改值 nx = 15
        set_resp = client.request(
            "setVariable",
            {"variablesReference": locals_ref1, "name": "nx", "value": "15"},
        )
        assert set_resp["success"] is True

        # 继续运行至第 2 个断点：inspect_all 第 22 行 (final_sum = res + nums[1])
        _ = client.request("continue", {"threadId": tid})
        _ = client.wait_event("stopped")

        st2 = client.request("stackTrace", {"threadId": tid})
        frames2 = cast(list[dict[str, object]], cast(dict[str, object], st2["body"])["stackFrames"])
        assert frames2[0]["name"] == "inspect_all"
        assert frames2[0]["line"] == 22
        top_fid2 = int(cast(int, frames2[0]["id"]))

        scopes2 = client.request("scopes", {"frameId": top_fid2})
        locals_ref2 = next(
            int(cast(int, s["variablesReference"]))
            for s in cast(
                list[dict[str, object]],
                cast(dict[str, object], scopes2["body"])["scopes"],
            )
            if s["name"] == "Locals"
        )
        vars2 = {
            str(v["name"]): v
            for v in cast(
                list[dict[str, object]],
                cast(
                    dict[str, object],
                    client.request("variables", {"variablesReference": locals_ref2})["body"],
                )["variables"],
            )
        }
        assert vars2["flag"]["type"] == "bool" and vars2["flag"]["value"] == "True"
        assert vars2["greeting"]["type"] == "str" and "'hi-cy'" in str(vars2["greeting"]["value"])
        assert vars2["nums"]["type"] == "list[int64]"
        assert "[10, 20, 30]" in str(vars2["nums"]["value"])
        assert vars2["scores"]["type"] == "dict[str, int64]"
        assert vars2["choice"]["type"] == "variant[int64, str]"
        assert "'branch-ok'" in str(vars2["choice"]["value"])
        # 因为在 shifted 中将 nx 改为 15，res 应为 15！
        assert vars2["res"]["value"] == "15"

        # 展开 list[int64] 的树状子节点
        nums_children = cast(
            list[dict[str, object]],
            cast(
                dict[str, object],
                client.request(
                    "variables",
                    {"variablesReference": int(cast(int, vars2["nums"]["variablesReference"]))},
                )["body"],
            )["variables"],
        )
        assert [str(c["value"]) for c in nums_children] == ["10", "20", "30"]

        # Watch 表达式：属性访问、容器下标、负下标、dict 键下标与 len()
        for expr, expected in (
            ("pt.y", "15"),
            ("nums[1]", "20"),
            ("nums[-1]", "30"),
            ('scores["alice"]', "95"),
            ("len(nums)", "3"),
            ("len(greeting)", "5"),
        ):
            ev_res = client.request(
                "evaluate",
                {"expression": expr, "frameId": top_fid2, "context": "watch"},
            )
            assert ev_res["success"] is True, f"Watch {expr} failed: {ev_res}"
            assert cast(dict[str, object], ev_res["body"])["result"] == expected

        # 单步 next：应干净停在第 23 行 (return final_sum)，不跳进合成 RAII 清理代码
        _ = client.request("next", {"threadId": tid})
        _ = client.wait_event("stopped")
        st3 = client.request("stackTrace", {"threadId": tid})
        frames3 = cast(list[dict[str, object]], cast(dict[str, object], st3["body"])["stackFrames"])
        assert frames3[0]["name"] == "inspect_all"
        assert frames3[0]["line"] == 23

        _ = client.request("continue", {"threadId": tid})
        _ = client.wait_event("terminated")
    finally:
        client.close()


def test_e2e_dap_raised_and_uncaught_exception_breakpoints(tmp_path: Path) -> None:
    """验证 Python 风格 ``Uncaught`` 与 ``Raised`` 异常断点及 ``exceptionInfo``。"""

    exc_cy = tmp_path / "exc_target.cy"
    _ = exc_cy.write_text(
        """\
def risky(msg: str) -> None:
    raise ValueError(msg)


def main() -> int64:
    try:
        risky("caught-safely")
    except ValueError:
        pass
    risky("fatal-uncaught")
    return 0
""",
        encoding="utf-8",
    )

    # 场景 1：仅勾选 uncaught（默认） -> 跳过 caught-safely，精准停在 fatal-uncaught！
    client1 = _DapTestClient()
    try:
        _ = client1.request("initialize", {"adapterID": "cy"})
        _ = client1.wait_event("initialized")
        _ = client1.request("setExceptionBreakpoints", {"filters": ["uncaught"]})
        lseq = client1.send(
            "launch",
            {
                "program": str(exc_cy),
                "console": "internalConsole",
                "buildCacheDir": str(tmp_path / ".cache1"),
            },
        )
        _ = client1.request("configurationDone", {})
        lresp = client1.wait_response(lseq)
        if not bool(lresp.get("success", False)):
            if _ptrace_blocked(str(lresp.get("message", ""))):
                return
            raise AssertionError(f"launch failed: {lresp}")

        stopped = client1.wait_event("stopped")
        sbody = cast(dict[str, object], stopped["body"])
        assert sbody["reason"] == "exception"
        exc_info = client1.request("exceptionInfo", {"threadId": sbody["threadId"]})
        ebody = cast(dict[str, object], exc_info["body"])
        assert ebody["exceptionId"] == "ValueError"
        assert ebody["description"] == "fatal-uncaught"
    finally:
        client1.close()

    # 场景 2：勾选 raised -> 第一次 raise ValueError("caught-safely") 立即停在 risky 第 2 行！
    client2 = _DapTestClient()
    try:
        _ = client2.request("initialize", {"adapterID": "cy"})
        _ = client2.wait_event("initialized")
        _ = client2.request("setExceptionBreakpoints", {"filters": ["raised", "uncaught"]})
        lseq2 = client2.send(
            "launch",
            {
                "program": str(exc_cy),
                "console": "internalConsole",
                "buildCacheDir": str(tmp_path / ".cache2"),
            },
        )
        _ = client2.request("configurationDone", {})
        lresp2 = client2.wait_response(lseq2)
        assert bool(lresp2.get("success", False))

        stopped2 = client2.wait_event("stopped")
        sbody2 = cast(dict[str, object], stopped2["body"])
        assert sbody2["reason"] == "exception"
        tid2 = int(cast(int, sbody2["threadId"]))

        st2 = client2.request("stackTrace", {"threadId": tid2})
        frames2 = cast(list[dict[str, object]], cast(dict[str, object], st2["body"])["stackFrames"])
        # cy_throw 已被隐藏，栈顶直接是用户源码 risky 第 2 行！
        assert frames2[0]["name"] == "risky"
        assert frames2[0]["line"] == 2

        exc_info2 = client2.request("exceptionInfo", {"threadId": tid2})
        ebody2 = cast(dict[str, object], exc_info2["body"])
        assert ebody2["exceptionId"] == "ValueError"
        assert ebody2["description"] == "caught-safely"
    finally:
        client2.close()


def test_e2e_vscode_integrated_terminal_handshake_and_breakpoint(tmp_path: Path) -> None:
    """模拟 VS Code 默认 ``integratedTerminal`` (``runInTerminal``) 握手顺序并验证断点命中。"""

    demo_cy = tmp_path / "term_bp.cy"
    _ = demo_cy.write_text(
        """\
def compute(v: int64) -> int64:
    doubled: int64 = v * 2
    return doubled + 1


def main() -> int64:
    out = compute(21)
    if out == 43:
        return 0
    return 1
""",
        encoding="utf-8",
    )

    client = _DapTestClient()
    try:
        init_resp = client.request(
            "initialize",
            {"adapterID": "cy", "supportsRunInTerminalRequest": True},
        )
        assert init_resp["success"] is True

        # 严格复刻 VS Code 真实发包顺序：launch 先发，随后发 setBreakpoints 与 configurationDone
        launch_seq = client.send(
            "launch",
            {
                "program": str(demo_cy),
                "console": "integratedTerminal",
                "buildCacheDir": str(tmp_path / ".cache_term"),
            },
        )
        _ = client.wait_event("initialized")
        bp_resp = client.request(
            "setBreakpoints",
            {
                "source": {"path": str(demo_cy)},
                "breakpoints": [{"line": 3}],
            },
        )
        assert bp_resp["success"] is True
        _ = client.request("setExceptionBreakpoints", {"filters": ["uncaught"]})
        cfg_resp = client.request("configurationDone", {})
        assert cfg_resp["success"] is True

        launch_resp = client.wait_response(launch_seq)
        if not bool(launch_resp.get("success", False)):
            if _ptrace_blocked(str(launch_resp.get("message", ""))):
                return
            raise AssertionError(f"integratedTerminal launch failed: {launch_resp}")

        assert len(client.terminal_children) == 1
        rit_cmd = cast(list[str], client.last_run_in_terminal.get("args", []))
        assert any("launcher.py" in part for part in rit_cmd)
        assert "--" in rit_cmd
        assert str(demo_cy.resolve()) in rit_cmd
        assert "env" in client.last_run_in_terminal
        stopped = client.wait_event("stopped")
        sbody = cast(dict[str, object], stopped["body"])
        assert sbody["reason"] == "breakpoint"
        tid = int(cast(int, sbody["threadId"]))
        st = client.request("stackTrace", {"threadId": tid})
        frames = cast(list[dict[str, object]], cast(dict[str, object], st["body"])["stackFrames"])
        assert frames[0]["name"] == "compute"
        assert frames[0]["line"] == 3
    finally:
        client.close()


def test_e2e_integrated_terminal_pty_strips_lldb_clear_and_preserves_history(
    tmp_path: Path,
) -> None:
    """验证标准 ``runInTerminal`` 在真实 PTY + ``TERM=xterm-256color`` 下剥离清屏并保留历史输出。"""

    demo_cy = tmp_path / "pty_term.cy"
    _ = demo_cy.write_text(
        """\
def main() -> int64:
    val: int64 = 55
    print(val)
    return 0
""",
        encoding="utf-8",
    )

    client = _DapTestClient(use_pty=True)
    try:
        _ = client.request(
            "initialize",
            {"adapterID": "cy", "supportsRunInTerminalRequest": True},
        )
        launch_seq = client.send(
            "launch",
            {
                "program": str(demo_cy),
                "console": "integratedTerminal",
                "buildCacheDir": str(tmp_path / ".cache_pty"),
            },
        )
        _ = client.wait_event("initialized")
        _ = client.request(
            "setBreakpoints",
            {"source": {"path": str(demo_cy)}, "breakpoints": [{"line": 3}]},
        )
        cfg_resp = client.request("configurationDone", {})
        assert cfg_resp["success"] is True

        launch_resp = client.wait_response(launch_seq)
        if not bool(launch_resp.get("success", False)):
            if _ptrace_blocked(str(launch_resp.get("message", ""))):
                return
            raise AssertionError(f"PTY integratedTerminal launch failed: {launch_resp}")

        assert len(client.terminal_children) == 1
        assert client.last_run_in_terminal.get("kind") == "integrated"
        assert client.last_run_in_terminal.get("title") == "Cy Debug Console"
        assert client.last_run_in_terminal.get("env") == {}
        rit_cmd = cast(list[str], client.last_run_in_terminal.get("args", []))
        assert any("launcher.py" in part for part in rit_cmd)
        assert str(demo_cy.resolve()) in rit_cmd

        stopped = client.wait_event("stopped")
        sbody = cast(dict[str, object], stopped["body"])
        assert sbody["reason"] == "breakpoint"
        tid = int(cast(int, sbody["threadId"]))

        # 确认 lldb-dap 内部的 capabilities 与 module 事件绝不泄漏到前端
        leaked_names = {str(e.get("event")) for e in client.all_events}
        assert "capabilities" not in leaked_names
        assert "module" not in leaked_names
        proc_events = [e for e in client.all_events if e.get("event") == "process"]
        assert proc_events
        proc_body = cast(dict[str, object], proc_events[0]["body"])
        assert proc_body["startMethod"] == "launch"
        assert proc_body["name"] == "pty_term.cy"

        # 继续运行使程序在 PTY 终端打印 55 并退出，断言清屏控制序列被彻底剥离！
        _ = client.request("continue", {"threadId": tid})
        _ = client.wait_event("terminated", timeout=5.0)
        exit_rc = client.terminal_children[0].wait(timeout=3.0)
        assert exit_rc == 0
        time.sleep(0.1)
        captured = bytes(client.pty_output)
        assert LLDB_CLEAR_SEQUENCE not in captured
        assert b"/usr/bin/env " in captured
        assert b"55" in captured
    finally:
        client.close()


def test_e2e_conditional_breakpoint_restart_and_completions(tmp_path: Path) -> None:
    """验证 Cy 条件断点、断点态 Restart（修改源码重编译重进断点）及控制台补全。"""

    loop_cy = tmp_path / "loop_restart.cy"
    _ = loop_cy.write_text(
        """\
def main() -> int64:
    flag: bool = True
    acc: int64 = 0
    i: int64 = 0
    while i < 8:
        acc = acc + 10
        i = i + 1
    return acc
""",
        encoding="utf-8",
    )

    # 第 1 次会话：测试 Cy 语法条件断点 `i == 5 and flag == True` + Stop 终止 + completions
    client1 = _DapTestClient()
    try:
        init1 = client1.request(
            "initialize",
            {"adapterID": "cy", "supportsRunInTerminalRequest": True},
        )
        caps1 = cast(dict[str, object], init1["body"])
        assert caps1["supportsTerminateRequest"] is False
        assert caps1["supportsRestartRequest"] is False

        lseq1 = client1.send(
            "launch",
            {
                "program": str(loop_cy),
                "console": "integratedTerminal",
                "buildCacheDir": str(tmp_path / ".cache_restart"),
            },
        )
        _ = client1.wait_event("initialized")
        # 在函数列表/指令断点等可选 VS Code 请求上也不应报错
        assert client1.request("setFunctionBreakpoints", {"breakpoints": []})["success"] is True
        assert client1.request("loadedSources", {})["success"] is True

        bp1 = client1.request(
            "setBreakpoints",
            {
                "source": {"path": str(loop_cy)},
                "breakpoints": [{"line": 6, "condition": "i == 5 and flag == True"}],
            },
        )
        assert bp1["success"] is True
        assert client1.request("configurationDone", {})["success"] is True

        lresp1 = client1.wait_response(lseq1)
        if not bool(lresp1.get("success", False)):
            if _ptrace_blocked(str(lresp1.get("message", ""))):
                return
            raise AssertionError(f"launch 1 failed: {lresp1}")

        stopped1 = client1.wait_event("stopped")
        tid1 = int(cast(int, cast(dict[str, object], stopped1["body"])["threadId"]))
        st1 = client1.request("stackTrace", {"threadId": tid1})
        fid1 = int(
            cast(
                int,
                cast(list[dict[str, object]], cast(dict[str, object], st1["body"])["stackFrames"])[
                    0
                ]["id"],
            )
        )
        eval_i = client1.request("evaluate", {"expression": "i", "frameId": fid1})
        assert cast(dict[str, object], eval_i["body"])["result"] == "5"

        comp = client1.request("completions", {"text": "ac", "frameId": fid1})
        labels = [
            t["label"]
            for t in cast(
                list[dict[str, object]],
                cast(dict[str, object], comp["body"])["targets"],
            )
        ]
        assert "acc" in labels

        # 模拟 VS Code 点击 Restart 的第 1 步：在暂停态发送 disconnect(restart=True)
        child1 = client1.terminal_children[0]
        disc1 = client1.request("disconnect", {"restart": True, "terminateDebuggee": True})
        assert disc1["success"] is True
        assert child1.wait(timeout=3.0) is not None
    finally:
        client1.close()

    # 模拟用户在 Restart 前把步长从 +10 改成 +100，随后 VS Code 拉起第 2 次会话自动增量重编译
    _ = loop_cy.write_text(
        loop_cy.read_text(encoding="utf-8").replace("acc + 10", "acc + 100"),
        encoding="utf-8",
    )
    client2 = _DapTestClient()
    try:
        _ = client2.request(
            "initialize",
            {"adapterID": "cy", "supportsRunInTerminalRequest": True},
        )
        lseq2 = client2.send(
            "launch",
            {
                "program": str(loop_cy),
                "console": "integratedTerminal",
                "buildCacheDir": str(tmp_path / ".cache_restart"),
            },
        )
        _ = client2.wait_event("initialized")
        _ = client2.request(
            "setBreakpoints",
            {
                "source": {"path": str(loop_cy)},
                "breakpoints": [{"line": 8}],
            },
        )
        assert client2.request("configurationDone", {})["success"] is True
        lresp2 = client2.wait_response(lseq2)
        assert bool(lresp2.get("success", False))

        stopped2 = client2.wait_event("stopped")
        tid2 = int(cast(int, cast(dict[str, object], stopped2["body"])["threadId"]))
        st2 = client2.request("stackTrace", {"threadId": tid2})
        fid2 = int(
            cast(
                int,
                cast(list[dict[str, object]], cast(dict[str, object], st2["body"])["stackFrames"])[
                    0
                ]["id"],
            )
        )
        eval_acc = client2.request("evaluate", {"expression": "acc", "frameId": fid2})
        assert cast(dict[str, object], eval_acc["body"])["result"] == "800"

        # 同时验证哪怕有客户端显式发 terminate，也能立刻强杀进程并发出 terminated 事件
        child2 = client2.terminal_children[0]
        term_resp = client2.request("terminate", {})
        assert term_resp["success"] is True
        _ = client2.wait_event("terminated", timeout=5.0)
        assert child2.wait(timeout=3.0) is not None
    finally:
        client2.close()


def test_e2e_pause_reports_pause_reason_without_exception_banner(tmp_path: Path) -> None:
    """验证运行中点击 Pause 时 ``stopped.reason`` 为 ``pause`` 且不弹假异常框。"""

    spin_cy = tmp_path / "spin_pause.cy"
    _ = spin_cy.write_text(
        """\
def spin() -> int64:
    k: int64 = 0
    while k >= 0:
        k = k + 1
    return k


def main() -> int64:
    return spin()
""",
        encoding="utf-8",
    )

    client = _DapTestClient()
    try:
        _ = client.request(
            "initialize",
            {"adapterID": "cy", "supportsRunInTerminalRequest": True},
        )
        lseq = client.send(
            "launch",
            {
                "program": str(spin_cy),
                "console": "integratedTerminal",
                "buildCacheDir": str(tmp_path / ".cache_pause"),
            },
        )
        _ = client.wait_event("initialized")
        assert client.request("configurationDone", {})["success"] is True
        lresp = client.wait_response(lseq)
        if not bool(lresp.get("success", False)):
            if _ptrace_blocked(str(lresp.get("message", ""))):
                return
            raise AssertionError(f"pause test launch failed: {lresp}")

        time.sleep(0.3)
        th = client.request("threads", {})
        threads_list = cast(
            list[dict[str, object]],
            cast(dict[str, object], th["body"])["threads"],
        )
        tid = int(cast(int, threads_list[0]["id"]))
        pause_resp = client.request("pause", {"threadId": tid})
        assert pause_resp["success"] is True

        stopped = client.wait_event("stopped", timeout=5.0)
        sbody = cast(dict[str, object], stopped["body"])
        assert sbody["reason"] == "pause"
        assert "SIGSTOP" not in str(sbody.get("description", ""))

        disc = client.request("disconnect", {"terminateDebuggee": True})
        assert disc["success"] is True
        assert client.terminal_children[0].wait(timeout=3.0) is not None
    finally:
        client.close()
