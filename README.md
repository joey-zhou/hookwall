<div align="center">

# 🛡️ hookwall

**A `<5MB`, zero-dependency, memory-safe Rust real-time firewall for AI coding agents — intercepts invisible Unicode prompt injections, ChainDrop worms, Slopsquatting packages, and secret exfiltration in `<5ms`.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20%7C%20Memory--Safe-DEA584.svg)](https://www.rust-lang.org/)
[![Binary Size](https://img.shields.io/badge/Binary-%3C5MB%20Static-brightgreen.svg)](#architecture)
[![Latency](https://img.shields.io/badge/Hot%20Path-%3C5ms-blueviolet.svg)](#architecture)

English | [简体中文](./README_CN.md)

</div>

---

## 🚨 What It Blocks

Modern autonomous coding agents read untrusted repositories, install packages, and run shell commands on your machine. **`hookwall`** is a single memory-safe Rust binary (`#![forbid(unsafe_code)]`) that attaches directly to your agent's native Pre-Tool / Post-Read lifecycle hooks and stops real-world attacks before execution:

| Threat Vector | How the Attack Works | How `hookwall` Neutralizes It |
|---|---|---|
| **👻 Invisible Unicode Injection (`U+E0000`)** | Malicious instructions encoded in zero-width / Unicode Tag characters (`U+E0000–U+E007F`, BiDi overrides) hidden inside `README.md`, `SKILL.md`, or code comments. | Decodes hidden payloads in `<1ms`, reveals the exact concealed text in a high-contrast terminal alert, and blocks or sanitizes before it enters context. |
| **🪱 ChainDrop / Config Persistence Worms** | Untrusted prompts trick the agent into modifying `.claude/settings.json`, `.cursor/`, `.git/hooks/`, `~/.bashrc`, or MCP configs to grant persistent RCE. | Enforces write-protection rules on sensitive agent config files, shell RC profiles, and Git hooks unless explicitly approved interactively. |
| **📦 Slopsquatting & Malicious Packages** | Agents hallucinate non-existent package names (or follow poisoned instructions) that attackers register on npm / PyPI / crates.io days earlier. | Intercepts `npm install`, `pip install`, `uv add`, `cargo add`, and package CLI commands; flags ultra-young registries, typosquats, and suspicious install scripts. |
| **🔑 Secret & Credential Exfiltration** | Poisoned tool outputs coax the agent into reading `~/.ssh/*`, `~/.aws/credentials`, `.env`, or piping tokens out via `curl`/`nc`/DNS. | Inspects both file-read targets and outbound shell commands with deterministic secret-pattern and exfil-sink rules (blocks `curl -d @.env`, base64 pipes, etc.). |

---

## 🤖 Supported Coding Agents

One single `<5MB` static binary (`hookwall init`) auto-detects and installs native lifecycle hooks across major coding agents:

| Agent | Hook Integration Point | Auto-Install (`hookwall init`) | Status |
|---|---|:---:|---|
| **Claude Code** | `PreToolUse` / `PostToolUse` (`settings.json`) | ✅ | Planned (M2) |
| **OpenCode** | Tool & Shell Guard Hooks (`opencode.jsonc`) | ✅ | Planned (M2) |
| **Codex CLI** | Exec / Approval Wrapper Hook | ✅ | Planned (M2) |
| **Cursor** | `.cursor/hooks.json` (`beforeShellExecution` / `beforeReadFile`) | ✅ | Planned (M2) |
| **Hermes Agent** | Pre-Tool Lifecycle Middleware | ✅ | Planned (M2) |
| **OpenClaw** | `before_tool_call` / `tool_result_persist` / `message_received` | ✅ | Planned (M2) |

---

## ⚡ 1-Line Install & Quick Start

> **Note:** `hookwall` is currently in active initial development (v0.1 scaffold).

```bash
# Planned 1-line prebuilt binary install (macOS / Linux)
curl -fsSL https://raw.githubusercontent.com/joey-zhou/hookwall/main/install.sh | sh

# Or install from crates.io via Cargo (once v0.1.0 is published)
cargo install hookwall

# Auto-detect installed coding agents and attach real-time hooks
hookwall init

# Scan an untrusted repository for hidden Unicode payloads or poisoned skills before opening it
hookwall scan ./some-untrusted-repo

# Inspect active hook wiring and hot-path latency diagnostics
hookwall doctor
```

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A["Coding Agent\n(Claude Code / OpenCode / Cursor /\nCodex / Hermes / OpenClaw)"] -->|"JSON stdin\n(Pre-Tool / Post-Read Hook)"| B["hookwall\n(Single Static Rust Binary <5MB)"]

    subgraph Engine ["Memory-Safe Deterministic <5ms Hot Path"]
        E1["1. Unicode Tag & BiDi Decoder\n(U+E0000 / ZWSP / RLO)"]
        E2["2. Sensitive Path & ChainDrop Guard\n(.claude / .git/hooks / ~/.ssh / .env)"]
        E3["3. Shell Exfil & Destructive AST Checker\n(curl/nc/base64/rm -rf)"]
        E4["4. Package Guard\n(npm / PyPI / crates.io Slopsquatting)"]
    end

    B --> E1 --> E2 --> E3 --> E4
    E4 -->|"Safe -> Exit 0"| ALLOW["Allow Tool Execution"]
    E4 -->|"Blocked -> Red Alert + Exit 2"| DENY["Block & Reveal Decoded Payload"]
    E4 -.->|"Optional M3 Plugin"| ONNX["Local ONNX Semantic Guard\n(Offline Loopback Sidecar)"]
```

For detailed threat models, hook JSON contracts, and sub-5ms latency guarantees, read [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md).

---

## 🗺️ Roadmap

- [x] **M0**: Memory-safe Rust (`edition = "2021"`, `#![forbid(unsafe_code)]`) single-binary scaffold, size-optimized release profile (`<5MB`), and threat architecture specification
- [ ] **M1**: Deterministic `<5ms` inspection core (Unicode Tag `U+E0000` decoder, ChainDrop path guard, shell exfil analyzer, Slopsquatting package verifier) + `hookwall scan`
- [ ] **M2**: Auto-wiring adapters (`hookwall init`) for Claude Code, OpenCode, Cursor, Codex, Hermes, and OpenClaw + high-contrast terminal threat decode UI
- [ ] **M3**: Cross-platform static release binaries (`darwin`/`linux`/`windows` via `cargo-dist`), tamper-evident local audit logs, and optional local offline ONNX semantic guardrail loopback interface

---

## 📄 License

[Apache License 2.0](./LICENSE) © 2026 JoeyZhou
