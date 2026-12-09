<div align="center">

# 🛡️ hookwall

**`<5MB` 零依赖、内存安全的 Rust 单二进制 AI 编程代理实时防火墙 —— `<5ms` 拦截隐藏 Unicode (`U+E0000`) 注入、ChainDrop 配置蠕虫、Slopsquatting 幻觉包与密钥外泄。**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20%7C%20Memory--Safe-DEA584.svg)](https://www.rust-lang.org/)
[![Binary Size](https://img.shields.io/badge/Binary-%3C5MB%20Static-brightgreen.svg)](#架构概览)
[![Latency](https://img.shields.io/badge/Hot%20Path-%3C5ms-blueviolet.svg)](#架构概览)

[English](./README.md) | 简体中文

</div>

---

## 🚨 它拦截什么威胁？

自主编程代理每天都在读取陌生开源仓库、安装第三方包并执行本机 Shell 命令。**`hookwall`** 采用纯安全 Rust 编写（`#![forbid(unsafe_code)]`），直接挂接各主流 Coding Agent 原生生命周期钩子，在危险动作执行前毫秒级拦停：

| 攻击向量 | 攻击手法 | `hookwall` 实时防御方式 |
|---|---|---|
| **👻 隐形 Unicode 注入（`U+E0000`）** | 将恶意提示词编码为肉眼完全不可见的 Unicode Tag（`U+E0000–U+E007F`）或 BiDi 反转字符，藏在 `README.md`、`SKILL.md` 或代码注释中。 | `<1ms` 实时解码隐形载荷，在终端弹出高对比度红框**当场显形隐藏毒液原文**并直接拦截。 |
| **🪱 ChainDrop / 配置持久化蠕虫** | 诱导 Agent 篡改 `.claude/settings.json`、`.cursor/`、`.git/hooks/`、`~/.bashrc` 或 MCP 配置，植入持久化后门。 | 对 Agent 核心配置文件、Shell 启动脚本与 Git Hooks 施加写保护门禁，未经人工显式确认一律拦截。 |
| **📦 Slopsquatting 幻觉恶意包** | 攻击者提前抢注大模型高频幻觉出的假包名，或在有毒文档中夹带刚注册几天的恶意 npm/PyPI/crates.io 包。 | 拦截 `npm install`、`pip install`、`uv add`、`cargo add` 等安装命令，实时核验包龄、下载量与拼写仿冒风险。 |
| **🔑 密钥与凭证外泄** | 诱导 Agent 读取 `~/.ssh/*`、`~/.aws/credentials`、`.env`，并通过 `curl`/`nc`/Base64/DNS 偷传出本机。 | 同时校验敏感文件读取目标与出站 Shell 命令模式（直接阻断 `curl -d @.env`、管道外传与破坏性删除）。 |

---

## 🤖 跨全平台 Coding Agent 支持矩阵

单个 `<5MB` 静态二进制执行 `hookwall init`，自动发现本机已安装的编程代理并一键挂钩：

| Coding Agent | 原生挂钩接入点 | 自动安装（`hookwall init`） | 计划状态 |
|---|---|:---:|---|
| **Claude Code** | `PreToolUse` / `PostToolUse` (`settings.json`) | ✅ | M2 交付 |
| **OpenCode** | 工具与 Shell 安全钩子（`opencode.jsonc`） | ✅ | M2 交付 |
| **Codex CLI** | 命令执行与审批拦截层 | ✅ | M2 交付 |
| **Cursor** | `.cursor/hooks.json`（`beforeShellExecution` / `beforeReadFile`） | ✅ | M2 交付 |
| **Hermes Agent** | Pre-Tool 生命周期安全中间件 | ✅ | M2 交付 |
| **OpenClaw** | `before_tool_call` / `tool_result_persist` / `message_received` | ✅ | M2 交付 |

---

## ⚡ 一行安装与快速开始

> **当前状态**：项目正处于 v0.1 早期核心引擎开发中，欢迎 Star / Watch 追踪首个跨平台静态二进制与 crates.io 发布。

```bash
# 规划中的一行预编译二进制安装命令（macOS / Linux）
curl -fsSL https://raw.githubusercontent.com/joey-zhou/hookwall/main/install.sh | sh

# 或通过 Cargo 安装（v0.1.0 发布后）
cargo install hookwall

# 自动检测本机已装 Coding Agent 并挂载实时防火墙钩子
hookwall init

# 打开陌生开源仓前，先静态扫描隐藏 Unicode 毒液与可疑 Skill
hookwall scan ./some-untrusted-repo

# 检查各 Agent 钩子挂接状态与热路径耗时诊断
hookwall doctor
```

---

## 🏗️ 架构概览

```mermaid
flowchart LR
    A["Coding Agent\n(Claude Code / OpenCode / Cursor /\nCodex / Hermes / OpenClaw)"] -->|"JSON stdin\n(Pre-Tool / Post-Read 钩子)"| B["hookwall\n(单静态 Rust 二进制 <5MB)"]

    subgraph Engine ["内存安全确定性 <5ms 热路径引擎"]
        E1["1. Unicode Tag 与 BiDi 解码器\n(U+E0000 / 零宽字符 / RLO)"]
        E2["2. 敏感路径与 ChainDrop 防护\n(.claude / .git/hooks / ~/.ssh / .env)"]
        E3["3. Shell 外泄与破坏命令剖析\n(curl/nc/base64/rm -rf)"]
        E4["4. 包安装防投毒核验\n(npm / PyPI / crates.io Slopsquatting)"]
    end

    B --> E1 --> E2 --> E3 --> E4
    E4 -->|"放行 -> Exit 0"| ALLOW["允许工具执行"]
    E4 -->|"阻断 -> 终端红框显形 + Exit 2"| DENY["阻断并打印解码后的恶意载荷"]
    E4 -.->|"可选 M3 扩展接口"| ONNX["本地离线 ONNX 语义防火墙\n(Loopback Sidecar)"]
```

完整威胁模型、多平台 Hook 协议契约与亚 5ms 延迟设计请参阅 [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)。

---

## 🗺️ 路线图

- [x] **M0**：纯安全 Rust（`edition = "2021"`、`#![forbid(unsafe_code)]`）单二进制骨架、极致体积编译配置（`<5MB`）与威胁模型架构文档
- [ ] **M1**：确定性 `<5ms` 检测内核（Unicode `U+E0000` 解码、ChainDrop 写保护、Shell 外泄剖析、Slopsquatting 核验）+ `hookwall scan`
- [ ] **M2**：一键自动挂钩（`hookwall init`）覆盖 6 大主流 Agent + 终端红框显形告警 UI
- [ ] **M3**：`cargo-dist` 全平台静态二进制发布、防篡改本地审计日志，以及可选本地离线 ONNX 语义护栏 Loopback Sidecar 接口

---

## 📄 开源协议

[Apache License 2.0](./LICENSE) © 2026 JoeyZhou
