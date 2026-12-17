"""A scripted compiler root for tests that exercise debug builds without compiling anything."""

from __future__ import annotations

from pathlib import Path

__all__: list[str] = ["write_fake_compiler"]

# Written to ``<root>/cyc/main.py``. The name of the compiled source selects the behavior, so a
# test chooses its scenario through the file name it launches.
_FAKE_MAIN = '''\
"""Scripted stand-in for ``cyc.main build``; see ``tests/fake_compiler.py``."""

import json
import os
import sys
import time
from pathlib import Path


def main() -> int:
    args = sys.argv[1:]
    source = Path(args[args.index("-g") + 1])
    exe = Path(args[args.index("-o") + 1])
    blocking = "sleep" in source.name
    if blocking:
        source.with_suffix(".pid").write_text(str(os.getpid()), encoding="utf-8")
    progress = os.environ.get("CY_PROGRESS", "<unset>")
    up_to_date = "fresh" in source.name
    exe.with_name(f"{exe.name}.env").write_text(progress, encoding="utf-8")
    if progress == "1":
        stages = (
            ("build.up_to_date",)
            if up_to_date
            else ("hir.load_semantic", "parse.cst", "llvm.codegen", "llvm.codegen")
        )
        for stage in stages:
            print(f'##cy-progress##{{"stage": "{stage}", "meta": {{}}}}', flush=True)
    if blocking:
        time.sleep(60)
        return 0
    if up_to_date:
        exe.write_text("#!/bin/sh\\n", encoding="utf-8")
        print(f"Up to date: {exe}", file=sys.stderr, flush=True)
        print(f"Built: {exe}", flush=True)
        return 0
    if "--diagnostics-json" in args:
        report = Path(args[args.index("--diagnostics-json") + 1])
        report.write_text(
            "not json"
            if "baddiag" in source.name
            else json.dumps(
                {
                    "error": "boom",
                    "diagnostics": [
                        {"path": str(source), "line": 3, "column": 7, "message": "boom"}
                    ],
                }
            ),
            encoding="utf-8",
        )
    if "fail" in source.name or "baddiag" in source.name:
        print(f"{source}:3:7: error: boom", file=sys.stderr, flush=True)
        return 1
    if "noexe" in source.name:
        return 0
    exe.write_text("#!/bin/sh\\n", encoding="utf-8")
    print("warning: something", file=sys.stderr, flush=True)
    print(f"Built: {exe}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def write_fake_compiler(root: Path) -> Path:
    """Write a ``cyc`` package whose ``build`` command is scripted by the source file name.

    Args:
        root: Directory to create; it becomes a valid ``compiler_root``.

    Returns:
        The root directory.

    Scenario by source file name: ``sleep`` records the compiler pid in ``<source stem>.pid``
    and then blocks for a minute; ``fail`` exits non-zero after writing the diagnostics file
    requested through ``--diagnostics-json``; ``baddiag`` writes malformed JSON instead;
    ``noexe`` exits successfully without an executable; ``fresh`` behaves like a compiler whose
    build driver found the target up to date, reporting only ``build.up_to_date``; any other
    name succeeds. Like the real compiler, stage markers are only printed when ``CY_PROGRESS=1``;
    the value of that variable is recorded in ``<executable>.env``. ``parse.cst`` is not a
    reported stage and the repeated ``llvm.codegen`` keeps the same label, so a consumer sees
    two distinct stage updates per run.
    """

    package = root / "cyc"
    package.mkdir(parents=True)
    _ = (package / "__init__.py").write_text("", encoding="utf-8")
    _ = (package / "main.py").write_text(_FAKE_MAIN, encoding="utf-8")
    return root
