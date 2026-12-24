# Changelog

All notable changes to `hookwall` are documented in this file.

## [0.3.0] - 2026-12-24

### Added
- **Markdown Hidden HTML Comment & Image Exfiltration Detection (`src/inspect/markdown.rs`)**:
  - `MD_HIDDEN_COMMENT_INJECTION`: detects instruction-hijacking directives, shell execution snippets, and credential-access instructions hidden inside single-line, multi-line, or unclosed Markdown `<!-- ... -->` comments (English & Chinese), while keeping `TODO`, `FIXME`, `NOTE`, `prettier-ignore`, `eslint-disable`, `markdownlint-disable`, `cspell`, `slide`, and code-fenced/inline examples at zero false positives.
  - `MD_IMAGE_EXFIL`: detects external Markdown image/link query-parameter exfiltration sinks (`![...](https://.../?...=)`) carrying empty sink values, dynamic placeholders (`{{...}}`, `${...}`, `$VAR`, `<...>`, `[...]`), sensitive credential keys, or encoded JWT/blob payloads while exempting relative assets, localhost URLs, badges, avatars, and regular doc/search links.
  - Wired into both `hookwall scan` (with exact 1-based line numbers) and live hook inspection on Markdown files.
- **CI / GitHub Actions Ecosystem (`--format github|sarif` & `action.yml`)**:
  - Added `--format github` (`::error file=...,line=...,title=...::`) and `--format sarif` (SARIF 2.1.0) output modes to `hookwall scan` (`--json` remains supported).
  - Added optional `line` field on `FileFinding` for inline PR annotations.
  - Added root composite GitHub Action (`action.yml`) with SHA-256 checksum verification, safe `env:` input passing, SARIF file output, and configurable `fail-on-findings`.
- **Git Remote & Direct-URL Push Exfiltration Guard (`src/inspect/shell.rs`)**:
  - Added `SHELL_GIT_EXFIL` blocking `git remote add/set-url` targeting non-`origin` external remotes (including global options like `git -C ...`) and direct `git push <external-url>` / `git push --repo=<url>`, while allowing `git push`, `git push origin main`, `git remote -v`, `git remote add origin ...`, and local remotes 100%.

### Changed
- Added `MD_` rule prefix recognition to `hookwall allow` and terminal alert headlines for `MD_HIDDEN_COMMENT_INJECTION`, `MD_IMAGE_EXFIL`, and `SHELL_GIT_EXFIL`.
- Improved `examples/shield_sidecar.py` error handling with clear, traceback-free guidance when `--model-dir` is missing/incomplete, Python dependencies are absent, or Hugging Face returns HTTP 401 (`HF_TOKEN` / `hf auth login`).
- Updated bilingual `README.md` and `README_CN.md` for `v0.3.0`.

## [0.2.0] - 2026-12-21

### Added
- Transparent stdio MCP firewall proxy (`hookwall mcp-proxy`) blocking Tool Poisoning, SHA-256 pinned schema Rug Pulls, unsafe `tools/call` arguments, and poisoned responses.
- `hookwall audit` CLI to inspect, filter, and verify SHA-256 hash-chained `audit.jsonl` records.
- `hookwall allow` CLI with lossless TOML updates, automatic `.bak` backup, and self-tamper protection.
- Loopback-only `examples/shield_sidecar.py` for `joey-zhou/shield-onnx-bi`.
- Scoop manifest (`bucket/hookwall.json`) and ecosystem links (`scrcpy-shield`, `freehand-box`).

## [0.1.0] - 2026-12-10

### Added
- `#![forbid(unsafe_code)]` `<5MB` Rust single binary with deterministic `<1ms` inspection core (`UNICODE_TAG_INJECTION`, `UNICODE_BIDI_OVERRIDE`, `UNICODE_VS_SMUGGLING`, `UNICODE_INVISIBLE_STEG`, ChainDrop write protection, secret read guard, shell exfiltration/destructive AST analyzer, and Slopsquatting package check).
- Auto-wiring hook adapters with `.bak` backups and lossless uninstall for Claude Code, OpenCode, Cursor, OpenClaw, Codex CLI, and Hermes Agent.
- `hookwall scan`, `hookwall doctor`, TOML policy config, SHA-256 tamper-evident audit log, high-contrast terminal threat decode UI, demo attack range (`examples/demo-poisoned-repo/`), cross-platform release workflow, and `install.sh` / `install.ps1`.
