> **语言 / Language**: [English](README.md) · **简体中文**

# cy-lang-dap

[Cy 编程语言](https://github.com/bowen-xu/cy-lang) 的 Debug Adapter Protocol（DAP）实现。

`cy-lang-dap` 在底层串联 `cy build -g`（DWARF 调试信息 + 侧车调试清单）与 LLVM 的 `lldb-dap`，为编译后的 Cy 程序提供接近 Python 调试器的源码级调试体验。

## 特性

- 过滤编译器内部符号的干净 `Locals` 与 `Globals` 作用域视图
- 反修饰（demangled）的 Cy 调用栈帧与准确源码行号映射
- 容器、variant、字符串与类的结构化变量树展示
- `Raised` 与 `Uncaught` Cy 异常断点
- Cy Watch 表达式求值与单步调试

## 环境要求

- Python `>= 3.14`
- 本地的 [`cy-lang`](https://github.com/bowen-xu/cy-lang) 仓库（作为 `dap/` 子模块使用时即上级目录）
- `PATH` 中可用的 LLVM `lldb-dap`（或在 VS Code 中通过 `cy.lldbDapPath` 指定）

## 安装与运行

```bash
pip install -e .
PYTHONPATH=src:.. python -m cy_lang_dap --stdio
```

## 开发验证

```bash
PYTHONPATH=src:.. ruff check src tests
PYTHONPATH=src:.. basedpyright src tests
PYTHONPATH=src:.. python -m pytest -q tests
```

## 开源许可

本项目采用 [MIT License](LICENSE) 开源。
