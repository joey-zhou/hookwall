# hookwall Architecture

## 1. Design Goals

1. **Single Memory-Safe Static Binary (`<5MB`, `#![forbid(unsafe_code)]`)**: Written in Rust with LTO, symbol stripping, `opt-level = "z"`, and `panic = "abort"`. Zero runtime dependencies (no Python, no Node.js, no Docker daemon) so developers can drop `hookwall` onto macOS, Linux, and Windows in seconds.
2. **Sub-5ms Deterministic Hot Path**: Every tool invocation from a coding agent invokes `hookwall guard`. Offline deterministic rules (Unicode decoding, path protection, shell exfil parsing) complete in `<5ms` P99 end-to-end (including process startup and JSON parsing) so daily coding remains imperceptibly fast.
3. **Zero False-Positive Developer Ergonomics**: Standard local workflows (`git status`, `cargo test`, `npm test`, editing project source files, reading `.env.example`, calling `localhost`) pass silently with zero friction; only verifiable high-risk operations trigger blocks or explicit override prompts.
4. **Protocol-Agnostic Core + Thin Agent Adapters**: Normalize diverse hook JSON envelopes from Claude Code, OpenCode, Cursor, Codex, Hermes, and OpenClaw into one unified `HookEvent` type.

---

## 2. System Flow

```mermaid
flowchart TD
    IN["Agent Lifecycle Hook (stdin JSON)"] --> ADAPTER["Agent Envelope Normalizer\n(src/adapter/*)"]
    ADAPTER --> EVENT["Canonical HookEvent\n(kind, tool, command, paths, content)"]

    subgraph Inspectors ["Zero-Allocation-First Deterministic Inspectors (<5ms)"]
        I1["Unicode Inspector\nU+E0000 Tags / BiDi / Zero-Width"]
        I2["ChainDrop & Path Inspector\nProtected Configs / Keys / .env"]
        I3["Shell & Exfil Inspector\nDestructive Ops / Outbound Pipes"]
        I4["Package Guard (On-Demand Cache)\nnpm / PyPI / crates.io Age & Typosquat"]
    end

    EVENT --> I1 & I2 & I3 & I4
    I1 & I2 & I3 & I4 --> POLICY["Policy Evaluator\n(src/policy.rs)"]
    POLICY --> AUDIT["Append-Only Hash-Chained Audit Log\n(~/.hookwall/audit.jsonl)"]
    POLICY -->|"ALLOW"| EXIT0["Exit 0 (Pass-Through)"]
    POLICY -->|"DENY"| ALERT["Render Red Terminal Alert +\nExit 2 / Structured Block JSON"]
    POLICY -.->|"Optional Semantic Escalation"| SEM["Semantic Provider Trait\n(Local ONNX Sidecar / HTTP Loopback)"]
```

---

## 3. Core Components

### 3.1 Canonical Event Model (`src/event.rs`)
All agent-specific hook payloads are decoded into a single strongly-typed Rust representation:
- `SourceAgent`: `ClaudeCode` | `OpenCode` | `Cursor` | `Codex` | `Hermes` | `OpenClaw`
- `Phase`: `PreTool` | `PostTool` | `FileRead` | `FileWrite` | `ShellExec`
- `ToolName`, `Command`, `TargetPaths`, `RawPayload`

### 3.2 Deterministic Security Inspectors (`src/inspect/`)
- **`unicode.rs`**: Scans tool inputs and read-back text in a single UTF-8 `char` pass for Unicode Tag Block (`U+E0000..=U+E007F`, mapping `(c as u32 - 0xE0000)` back to readable ASCII to reveal concealed prompt injections), BiDi control overrides (`U+202A..=U+202E`, `U+2066..=U+2069`), and suspicious invisible character density.
- **`pathguard.rs`**: Canonicalizes paths safely (expanding `~`, resolving `..` traversal and symlinks) to guard against ChainDrop persistence writes (`.claude/settings*.json`, `.cursor/hooks.json`, `.git/hooks/*`, `~/.bashrc`, `~/.zshrc`, `~/.ssh/authorized_keys`) and secret reads (`~/.ssh/id_*`, `~/.aws/credentials`, `.env`, `.npmrc`, `~/.kube/config`).
- **`shell.rs`**: Tokenizes shell commands safely (handling quotes, subshells, `base64`, `eval`, redirections) to flag outbound credential exfiltration (`curl`/`wget`/`nc` combined with secret paths or env interpolation) and catastrophic commands (`rm -rf /`, `rm -rf ~`, `curl ... | sh`).
- **`pkgcheck.rs`**: Triggered **only** on package installation commands (`npm i`, `pip install`, `uv add`, `cargo add`). Queries registry metadata with a strict timeout (`<=800ms`) and local JSON TTL cache to detect newly created packages (<14 days), near-zero downloads, and Levenshtein distance-1 typosquats against top packages.

### 3.3 Agent Hook Adapters (`src/adapter/`)
- Each supported agent has a small, isolated adapter implementing a shared `AgentAdapter` trait:
  1. Locates its config file and safely merges/removes `hookwall` entries during `hookwall init` / `hookwall uninstall` (always creating a timestamped `.bak` backup first).
  2. Parses its stdin JSON payload and emits the exact allow/deny response expected by that agent.

### 3.4 Optional Semantic Guardrail Trait (`src/semantic.rs`)
- The core binary remains 100% pure Rust with zero ML runtime bloat or native shared library dependencies.
- For advanced indirect prompt injection detection on complex natural-language tool outputs, `hookwall` defines a clean optional loopback HTTP/JSON provider trait (`SemanticChecker`) that connects to an external local offline ONNX guardrail sidecar when enabled in `~/.hookwall/config.toml`.

---

## 4. Planned Directory Structure

```text
hookwall/
├── src/
│   ├── main.rs              # CLI entrypoint (init / guard / scan / doctor)
│   ├── event.rs             # Canonical HookEvent, Finding & Decision types
│   ├── inspect/             # unicode.rs, pathguard.rs, shell.rs, pkgcheck.rs
│   ├── adapter/             # claude.rs, opencode.rs, cursor.rs, codex.rs, hermes.rs, openclaw.rs
│   ├── policy.rs            # TOML policy loader, allowlist, SHA-256 hash-chained audit log
│   ├── semantic.rs          # Optional loopback ONNX semantic sidecar client trait
│   └── ui.rs                # High-contrast terminal threat decode renderer
├── docs/
│   └── ARCHITECTURE.md
├── Cargo.toml
└── LICENSE
```
