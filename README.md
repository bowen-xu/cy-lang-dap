> **Language**: **English** · [简体中文](README.zh-CN.md)

# cy-lang-dap

Debug Adapter Protocol (DAP) implementation for the [Cy programming language](https://github.com/bowen-xu/cy-lang).

`cy-lang-dap` provides a Python-debugger-like debugging experience for compiled Cy binaries by orchestrating `cy build -g` (DWARF debug info + sidecar debug manifest) and LLVM's `lldb-dap` behind the scenes.

## Features

- Clean `Locals` and `Globals` variable scopes with compiler internals filtered out
- Demangled Cy stack frames and accurate source-line mapping
- Structured variable tree formatters for Cy containers, variants, strings, and classes
- `Raised` and `Uncaught` Cy exception breakpoints
- Cy watch expression evaluation and stepping support
- Status-bar build progress with compiler stage updates, and Cancel while `cy build -g` runs
- Compile errors in the Debug Console as links to the source line

## Launch build feedback

The automatic `cy build -g` that precedes every `launch` is reported through standard DAP, so any client can show it:

- An `output` event announces the build. When the client declares `supportsProgressReporting`, `progressStart`, `progressUpdate`, and `progressEnd` (progress id `cy-build`) carry the compiler stage.
- The compiler's build driver decides whether a build is needed; the adapter never does. When the target is already up to date, the compiler reports the single stage `build.up_to_date`, which becomes one `progressUpdate` reading `已是最新，跳过编译` instead of the compile stages.
- A `cancel` request for progress id `cy-build` or for the pending `launch` request—as well as `disconnect` or `terminate`—kills the compiler process group, so no orphaned compiler outlives the session. The session then ends quietly: `launch` fails with `showUser: false`.
- On a compile error the adapter emits `progressEnd`, one `output` (stderr) event per located diagnostic with `source`, `line`, and `column`, and a custom `cyBuildFailed` event whose body is `{ "message": ..., "diagnostics": [{ "path", "line", "column", "message" }] }`. It then fails `launch` with a short summary and sends `terminated`.

The adapter asks the compiler for located diagnostics through `cy build --diagnostics-json` and for stage updates through `CY_PROGRESS=1`; both are opt-in compiler features.

## Prerequisites

- Python `>= 3.14`
- A local checkout of [`cy-lang`](https://github.com/bowen-xu/cy-lang) (typically the parent directory when used as the `dap/` submodule)
- LLVM `lldb-dap` available on `PATH` (or configured via `cy.lldbDapPath` in VS Code)

## Installation

```bash
pip install -e .
```

## Running

Start the debug adapter over stdio (pointing `PYTHONPATH` to `src` and the `cy-lang` repository root):

```bash
PYTHONPATH=src:/path/to/cy-lang python -m cy_lang_dap --stdio
```

When running from the `dap/` submodule inside `cy-lang`:

```bash
PYTHONPATH=src:.. python -m cy_lang_dap --stdio
```

## Development & Verification

```bash
PYTHONPATH=src:.. ruff check src tests
PYTHONPATH=src:.. basedpyright src tests
PYTHONPATH=src:.. python -m pytest -q tests
```

## License

Licensed under the [MIT License](LICENSE).
