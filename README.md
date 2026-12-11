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
