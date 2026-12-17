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
- 随编译阶段更新的状态栏构建进度，`cy build -g` 运行期间可随时取消
- 编译错误在 Debug Console 中以源码行链接列出

## 启动时的构建反馈

每次 `launch` 之前的自动 `cy build -g` 通过标准 DAP 上报，因此任何客户端都能展示：

- 一个 `output` 事件宣告构建开始。客户端声明 `supportsProgressReporting` 时，`progressStart`、`progressUpdate` 与 `progressEnd`（进度 id 为 `cy-build`）携带当前编译阶段。
- 是否需要构建由编译器的构建驱动决定，适配器从不自行判断。目标已是最新时，编译器只报告 `build.up_to_date` 一个阶段，适配器将其转为一条 `已是最新，跳过编译` 的 `progressUpdate`，而不是各编译阶段。
- 针对进度 id `cy-build` 或待处理 `launch` 请求的 `cancel` 请求（以及 `disconnect`、`terminate`）会杀掉编译器进程组，避免孤儿编译进程存活到会话结束之后。随后会话静默收场：`launch` 以 `showUser: false` 失败。
- 编译出错时，适配器依次发出 `progressEnd`、每条带位置诊断一个 `output`（stderr）事件（携带 `source`、`line`、`column`）以及自定义事件 `cyBuildFailed`，其 body 为 `{ "message": ..., "diagnostics": [{ "path", "line", "column", "message" }] }`；再以简短摘要使 `launch` 失败并发送 `terminated`。

带位置的诊断通过 `cy build --diagnostics-json` 获取，阶段更新通过 `CY_PROGRESS=1` 获取；二者均为编译器的按需功能。

## 环境要求

- Python `>= 3.14`
- 本地的 [`cy-lang`](https://github.com/bowen-xu/cy-lang) 仓库（作为 `dap/` 子模块使用时即上级目录）
- `PATH` 中可用的 LLVM `lldb-dap`（或在 VS Code 中通过 `cy.lldbDapPath` 指定）

## 安装

```bash
pip install -e .
```

## 运行

通过 stdio 启动调试适配器（`PYTHONPATH` 指向 `src` 与 `cy-lang` 仓库根目录）：

```bash
PYTHONPATH=src:/path/to/cy-lang python -m cy_lang_dap --stdio
```

在 `cy-lang` 内作为 `dap/` 子模块运行时：

```bash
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
