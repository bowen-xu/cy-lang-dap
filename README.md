# cy-lang-dap

Debug Adapter Protocol (DAP) implementation for the Cy programming language.

`cy-lang-dap` provides a Python-debugger-like debugging experience for Cy programs (clean `Locals`/`Globals` scopes, demangled Cy stack frames, Cy container/variant/class tree formatters, `Raised` and `Uncaught` Cy exception breakpoints, and Cy watch expression evaluation) while orchestrating `cy build -g` and `lldb-dap` behind the scenes.

## Quick Verification

```bash
conda activate cylang
PYTHONPATH=src:.. ruff check src tests
PYTHONPATH=src:.. basedpyright src tests
PYTHONPATH=src:.. pytest -q tests
```

## Run

```bash
PYTHONPATH=src:.. python -m cy_lang_dap --stdio
```
