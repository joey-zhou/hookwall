# Changelog

All notable changes to `hookwall` are documented in this file.

## [0.4.0] - 2027-01-01

### Added
- **Compound Shell & Implicit Destructive Target Guard (`src/inspect/shell.rs`, `src/inspect/pathguard.rs`)**:
  - Added stateful `effective_cwd` tracking across chained `cd` / `pushd` / `popd` / `Set-Location` segments (`&&`, `;`, `\n`) so implicit deletes such as `cd .. && rm -rf *`, `cd .. && rm -rf app`, `cd / && rm -rf etc`, and `pushd .. && rm -rf .` are blocked.
  - Added cross-platform Git Bash / Cygwin / WSL mount path normalization (`/c/...`, `/cygdrive/c/...`, `/mnt/c/...`) and raw backslash preservation for Windows destructive paths (`C:\Windows\System32`, `C:\*`).
  - Added detection for un-narrowed `find . -delete`, `find . -exec rm -r`, standalone and piped `xargs rm -rf`, and PowerShell `Remove-Item -Recurse -Force` (including `Get-ChildItem | Remove-Item -Recurse -Force`) while keeping `rm -rf ./dist`, `cargo clean`, `find ./dist -delete`, `find . -name "*.tmp" -delete`, `find ./dist -type f | xargs rm -rf`, and `Remove-Item -Recurse -Force .\dist` at zero false positives.
- **Multi-Workspace Credential Domain Isolation (`[workspace_profiles]` in `src/policy.rs`)**:
  - Added `[workspace_profiles.<name>]` support binding project roots to isolated credential domains (`allowed_credentials`, `denied_paths`, `allow_paths`, `allow_domains`, `isolate_global_credentials`).
  - Emits `WORKSPACE_CREDENTIAL_ISOLATION` (critical) when an agent in workspace A accesses workspace B, workspace B's bound credentials, or global `~/.aws` / `~/.ssh` / `~/.npmrc` / `~/.kube` / `~/.docker` / `~/.gnupg` credentials outside its own `allowed_credentials` — enforced across both file tools and chained shell commands (`cd ../b && cat credentials.json`), and never bypassed by global `[allowlist].paths`.
- **Upgraded `hookwall doctor` Health Check (`src/main.rs`, `src/adapter/mod.rs`, `src/semantic.rs`, `src/ui.rs`)**:
  - Added `--json` structured output and ANSI-colorized text report (respecting `NO_COLOR`).
  - Added read-only hook probes for **Windsurf**, **Cline**, and **Gemini CLI** alongside the 6 managed adapters (Claude Code, OpenCode, Cursor, OpenClaw, Codex CLI, Hermes Agent).
  - Added policy validation (`workspace_profiles` non-empty `root` check & summary) and optional loopback ONNX sidecar `/health` connectivity probing (`probe_sidecar`, strictly enforcing loopback-only endpoints and failing open when unreachable).

### Changed
- Added `WORKSPACE_` rule prefix recognition to `hookwall allow` and terminal alert headline/guidance for `WORKSPACE_CREDENTIAL_ISOLATION`.
- Updated `bucket/hookwall.json` Scoop manifest template, `action.yml` version example, and bilingual `README.md` / `README_CN.md` for `v0.4.0`.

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
- Loopback-only `examples/shield_sidecar.py` for `zzq980308/shield-onnx-bi`.
- Scoop manifest (`bucket/hookwall.json`) and ecosystem links (`scrcpy-shield`, `freehand-box`).

## [0.1.0] - 2026-12-10

### Added
- `#![forbid(unsafe_code)]` `<5MB` Rust single binary with deterministic `<1ms` inspection core (`UNICODE_TAG_INJECTION`, `UNICODE_BIDI_OVERRIDE`, `UNICODE_VS_SMUGGLING`, `UNICODE_INVISIBLE_STEG`, ChainDrop write protection, secret read guard, shell exfiltration/destructive AST analyzer, and Slopsquatting package check).
- Auto-wiring hook adapters with `.bak` backups and lossless uninstall for Claude Code, OpenCode, Cursor, OpenClaw, Codex CLI, and Hermes Agent.
- `hookwall scan`, `hookwall doctor`, TOML policy config, SHA-256 tamper-evident audit log, high-contrast terminal threat decode UI, demo attack range (`examples/demo-poisoned-repo/`), cross-platform release workflow, and `install.sh` / `install.ps1`.
