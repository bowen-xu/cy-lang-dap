"""A lightweight DAP client that drives a ``python -m cy_lang_dap --stdio`` subprocess in tests."""

from __future__ import annotations

import errno
import os
import pty
import queue
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import BinaryIO, cast

from cy_lang_dap import read_dap_message, write_dap_message

__all__: list[str] = ["DapTestClient"]


class DapTestClient:
    """Lightweight test client driving a ``python -m cy_lang_dap --stdio`` subprocess.

    Attributes:
        terminal_children: Processes started through ``runInTerminal``.
        last_run_in_terminal: Arguments of the most recent ``runInTerminal`` request.
        all_events: Every event received so far, in arrival order.
        pty_output: Bytes captured from the pseudo-terminal of ``runInTerminal`` children.
    """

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
        """Start the adapter subprocess and its reader thread.

        Args:
            use_pty: Run ``runInTerminal`` children on a pseudo-terminal.
        """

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
        """Send a request without waiting for its response.

        Args:
            command: DAP command name.
            arguments: Request arguments.

        Returns:
            The sequence number assigned to the request.
        """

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
        """Wait for the response to a previously sent request.

        Args:
            req_seq: Sequence number returned by ``send``.
            timeout: Maximum time to wait in seconds.

        Returns:
            The response message.

        Raises:
            TimeoutError: If the response does not arrive in time.
        """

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
        """Send a request and wait for its response.

        Args:
            command: DAP command name.
            arguments: Request arguments.
            timeout: Maximum time to wait for the response in seconds.

        Returns:
            The response message.

        Raises:
            TimeoutError: If the response does not arrive in time.
        """

        seq = self.send(command, arguments)
        return self.wait_response(seq, timeout=timeout)

    def wait_event(self, event_name: str, timeout: float = 20.0) -> dict[str, object]:
        """Wait for the next event of the given name, discarding other queued events.

        Args:
            event_name: Event to wait for; events before it remain in ``all_events``.
            timeout: Maximum time to wait in seconds.

        Returns:
            The event message.

        Raises:
            TimeoutError: If the event does not arrive in time.
        """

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

    def wait_until(
        self,
        condition: Callable[[list[dict[str, object]]], bool],
        timeout: float = 20.0,
    ) -> list[dict[str, object]]:
        """Wait until ``condition`` holds for the events received so far.

        Unlike ``wait_event``, nothing is consumed, so later waits still see every event.

        Args:
            condition: Predicate over the events in arrival order.
            timeout: Maximum time to wait in seconds.

        Returns:
            The events received so far.

        Raises:
            TimeoutError: If the condition does not hold in time.
        """

        deadline = time.monotonic() + timeout
        while True:
            events = list(self.all_events)
            if condition(events):
                return events
            if time.monotonic() > deadline:
                raise TimeoutError("Timed out waiting for the requested events")
            time.sleep(0.01)

    def close(self) -> None:
        """Disconnect from the adapter, or kill it if it does not exit in time."""

        if self.proc.poll() is None:
            try:
                _ = self.request("disconnect", {}, timeout=3.0)
            except OSError, TimeoutError:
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
