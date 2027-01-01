pub mod claude;
pub mod codex;
pub mod cursor;
pub mod hermes;
pub mod openclaw;
pub mod opencode;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::event::{Decision, HookEvent, InspectionReport, SourceAgent};

/// Result of wiring `hookwall` into a coding agent's configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    pub agent: SourceAgent,
    pub changed: bool,
    pub config_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub detail: String,
}

/// Result of removing `hookwall` entries from a coding agent's configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallOutcome {
    pub agent: SourceAgent,
    pub changed: bool,
    pub config_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub detail: String,
}

/// Protocol and configuration adapter for a single AI coding agent.
pub trait AgentAdapter {
    fn agent(&self) -> SourceAgent;
    fn display_name(&self) -> &'static str;
    fn config_path(&self, home: &Path, cwd: &Path) -> PathBuf;
    fn detect_installed(&self, home: &Path, cwd: &Path) -> bool;
    fn is_wired(&self, home: &Path, cwd: &Path) -> bool;
    fn parse_event(&self, raw_json: &str) -> Result<HookEvent, String>;
    fn format_response(&self, event: &HookEvent, report: &InspectionReport) -> Option<String>;
    fn install(
        &self,
        home: &Path,
        cwd: &Path,
        hookwall_bin: &str,
    ) -> Result<InstallOutcome, String>;
    fn uninstall(&self, home: &Path, cwd: &Path) -> Result<UninstallOutcome, String>;
}

/// Read-only hook discovery snapshot reported by `hookwall doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentHookStatus {
    pub name: String,
    pub detected: bool,
    pub hooked: bool,
    pub managed: bool,
    pub config_path: String,
}

/// Return all 6 supported coding agent adapters in deterministic display order.
pub fn all_adapters() -> Vec<Box<dyn AgentAdapter>> {
    vec![
        Box::new(claude::ClaudeAdapter),
        Box::new(opencode::OpenCodeAdapter),
        Box::new(cursor::CursorAdapter),
        Box::new(openclaw::OpenClawAdapter),
        Box::new(codex::CodexAdapter),
        Box::new(hermes::HermesAdapter),
    ]
}

/// Probe additional popular coding agents (Windsurf, Cline, Gemini CLI) in read-only mode
/// so `hookwall doctor` surfaces their installation & hook status without altering user files.
pub fn probe_extra_agents(home: &Path, _cwd: &Path) -> Vec<AgentHookStatus> {
    let windsurf_dir = home.join(".codeium").join("windsurf");
    let windsurf_hooks = windsurf_dir.join("hooks.json");
    let windsurf_mcp = windsurf_dir.join("mcp_config.json");
    let windsurf_cfg = if windsurf_hooks.exists() {
        windsurf_hooks.clone()
    } else if windsurf_mcp.exists() {
        windsurf_mcp.clone()
    } else {
        windsurf_hooks.clone()
    };
    let windsurf_detected = windsurf_dir.exists() || command_exists_in_path("windsurf");
    let windsurf_hooked =
        file_references_hookwall(&windsurf_hooks) || file_references_hookwall(&windsurf_mcp);

    let cline_dir = home.join(".cline");
    let vscode_cline_dir = vscode_cline_storage_dir(home);
    let cline_mcp = vscode_cline_dir
        .as_ref()
        .map(|d| d.join("settings").join("cline_mcp_settings.json"))
        .unwrap_or_else(|| cline_dir.join("cline_mcp_settings.json"));
    let cline_detected = cline_dir.exists()
        || vscode_cline_dir.as_ref().is_some_and(|d| d.exists())
        || command_exists_in_path("cline");
    let cline_hooked = file_references_hookwall(&cline_mcp)
        || file_references_hookwall(&cline_dir.join("hooks.json"));

    let gemini_dir = home.join(".gemini");
    let gemini_cfg = gemini_dir.join("settings.json");
    let gemini_detected = gemini_dir.exists() || command_exists_in_path("gemini");
    let gemini_hooked = file_references_hookwall(&gemini_cfg);

    vec![
        AgentHookStatus {
            name: "Windsurf".to_string(),
            detected: windsurf_detected,
            hooked: windsurf_hooked,
            managed: false,
            config_path: windsurf_cfg.display().to_string(),
        },
        AgentHookStatus {
            name: "Cline".to_string(),
            detected: cline_detected,
            hooked: cline_hooked,
            managed: false,
            config_path: cline_mcp.display().to_string(),
        },
        AgentHookStatus {
            name: "Gemini CLI".to_string(),
            detected: gemini_detected,
            hooked: gemini_hooked,
            managed: false,
            config_path: gemini_cfg.display().to_string(),
        },
    ]
}

fn vscode_cline_storage_dir(home: &Path) -> Option<PathBuf> {
    if cfg!(windows) {
        env::var_os("APPDATA").map(|appdata| {
            PathBuf::from(appdata)
                .join("Code")
                .join("User")
                .join("globalStorage")
                .join("saoudrizwan.claude-dev")
        })
    } else if cfg!(target_os = "macos") {
        Some(
            home.join("Library")
                .join("Application Support")
                .join("Code")
                .join("User")
                .join("globalStorage")
                .join("saoudrizwan.claude-dev"),
        )
    } else {
        Some(
            home.join(".config")
                .join("Code")
                .join("User")
                .join("globalStorage")
                .join("saoudrizwan.claude-dev"),
        )
    }
}

fn file_references_hookwall(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    lower.contains("hookwall") && (lower.contains("guard") || lower.contains("mcp-proxy"))
}

/// Look up the concrete adapter for a given `SourceAgent`.
pub fn adapter_for(agent: SourceAgent) -> Option<Box<dyn AgentAdapter>> {
    match agent {
        SourceAgent::ClaudeCode => Some(Box::new(claude::ClaudeAdapter)),
        SourceAgent::OpenCode => Some(Box::new(opencode::OpenCodeAdapter)),
        SourceAgent::Cursor => Some(Box::new(cursor::CursorAdapter)),
        SourceAgent::OpenClaw => Some(Box::new(openclaw::OpenClawAdapter)),
        SourceAgent::Codex => Some(Box::new(codex::CodexAdapter)),
        SourceAgent::Hermes => Some(Box::new(hermes::HermesAdapter)),
        SourceAgent::Generic => None,
    }
}

/// Create a timestamped `.bak` copy before modifying any existing user configuration file.
pub fn backup_existing_file(path: &Path) -> Result<Option<PathBuf>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let parent = path.parent().unwrap_or_else(|| Path::new("."));

    // Avoid ever overwriting an existing backup if `init`/`uninstall` runs twice in the same second.
    let mut candidate = parent.join(format!("{file_name}.{ts}.bak"));
    let mut suffix = 1u32;
    while candidate.exists() {
        candidate = parent.join(format!("{file_name}.{ts}-{suffix}.bak"));
        suffix += 1;
    }

    fs::copy(path, &candidate).map_err(|err| {
        format!(
            "failed to create backup {} -> {}: {err}",
            path.display(),
            candidate.display()
        )
    })?;
    Ok(Some(candidate))
}

/// Read an existing JSON/JSONC file as an object, or return an empty map if absent.
pub fn read_json_object_or_empty(path: &Path, jsonc: bool) -> Result<Map<String, Value>, String> {
    if !path.exists() {
        return Ok(Map::new());
    }
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let trimmed = raw.trim_start_matches('\u{FEFF}');
    if trimmed.trim().is_empty() {
        return Ok(Map::new());
    }
    let cleaned = if jsonc {
        strip_jsonc(trimmed)
    } else {
        trimmed.to_string()
    };
    let val: Value = serde_json::from_str(&cleaned)
        .map_err(|err| format!("invalid JSON in {}: {err}", path.display()))?;
    val.as_object()
        .cloned()
        .ok_or_else(|| format!("expected top-level JSON object in {}", path.display()))
}

/// Atomically write formatted JSON (creating parent directories if needed).
pub fn write_json_object(path: &Path, obj: &Map<String, Value>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory {}: {err}", parent.display()))?;
    }
    let mut rendered = serde_json::to_string_pretty(&Value::Object(obj.clone()))
        .map_err(|err| format!("failed to serialize JSON: {err}"))?;
    rendered.push('\n');

    let tmp_name = format!(
        ".{}.hookwall.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config"),
        std::process::id()
    );
    let tmp_path = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);
    fs::write(&tmp_path, rendered.as_bytes())
        .map_err(|err| format!("failed to write temp file {}: {err}", tmp_path.display()))?;

    // Windows `fs::rename` fails if destination exists; fall back to direct write + cleanup.
    if fs::rename(&tmp_path, path).is_err() {
        let write_res = fs::write(path, rendered.as_bytes());
        let _ = fs::remove_file(&tmp_path);
        write_res.map_err(|err| format!("failed to update {}: {err}", path.display()))?;
    }
    Ok(())
}

/// Format a quoted command invocation suitable for cross-platform agent hook runners.
pub fn format_guard_command(hookwall_bin: &str, agent_flag: &str) -> String {
    if hookwall_bin.contains(' ') {
        format!("\"{hookwall_bin}\" guard --agent {agent_flag}")
    } else {
        format!("{hookwall_bin} guard --agent {agent_flag}")
    }
}

/// True when a hook command string was installed by `hookwall`.
pub fn is_hookwall_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    lower.contains("hookwall") && lower.contains("guard")
}

/// Build a concise single-line denial reason for native agent JSON block responses.
pub fn block_reason_summary(report: &InspectionReport) -> String {
    if report.findings.is_empty() {
        return "[hookwall] Blocked by security policy".to_string();
    }
    let first = &report.findings[0];
    if let Some(ref decoded) = first.decoded_payload {
        format!(
            "[hookwall] {} ({}): {} | decoded: {}",
            first.rule_id,
            first.severity.as_str(),
            first.summary,
            decoded
        )
    } else {
        format!(
            "[hookwall] {} ({}): {}",
            first.rule_id,
            first.severity.as_str(),
            first.summary
        )
    }
}

/// Check if an executable name is discoverable on the current `PATH`.
pub fn command_exists_in_path(binary_name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    let candidates: Vec<String> = if cfg!(windows) {
        vec![
            format!("{binary_name}.exe"),
            format!("{binary_name}.cmd"),
            format!("{binary_name}.bat"),
            binary_name.to_string(),
        ]
    } else {
        vec![binary_name.to_string()]
    };
    for dir in env::split_paths(&path_var) {
        for cand in &candidates {
            if dir.join(cand).is_file() {
                return true;
            }
        }
    }
    false
}

/// Strip `//` line comments, `/* ... */` block comments, and trailing commas from JSONC safely.
pub fn strip_jsonc(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;

    while i < len {
        let ch = chars[i];
        if in_string {
            no_comments.push(ch);
            if ch == '\\' && i + 1 < len {
                no_comments.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if ch == '"' {
            in_string = true;
            no_comments.push(ch);
            i += 1;
            continue;
        }

        if ch == '/' && i + 1 < len && chars[i + 1] == '/' {
            i += 2;
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        if ch == '/' && i + 1 < len && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < len && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }

        no_comments.push(ch);
        i += 1;
    }

    // Remove trailing commas immediately before `}` or `]` outside strings.
    let c2: Vec<char> = no_comments.chars().collect();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0;
    in_string = false;
    while j < c2.len() {
        let ch = c2[j];
        if in_string {
            out.push(ch);
            if ch == '\\' && j + 1 < c2.len() {
                out.push(c2[j + 1]);
                j += 2;
                continue;
            }
            if ch == '"' {
                in_string = false;
            }
            j += 1;
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            j += 1;
            continue;
        }
        if ch == ',' {
            let mut look = j + 1;
            while look < c2.len() && c2[look].is_whitespace() {
                look += 1;
            }
            if look < c2.len() && (c2[look] == '}' || c2[look] == ']') {
                j += 1;
                continue;
            }
        }
        out.push(ch);
        j += 1;
    }
    out
}

/// Helper to merge a string-array hook entry (`hooks.<event> = [{ "command": ... }]`) cleanly.
pub fn merge_command_object_hook(
    hooks_obj: &mut Map<String, Value>,
    event_key: &str,
    command: &str,
) -> bool {
    let entry = hooks_obj
        .entry(event_key.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let Some(arr) = entry.as_array_mut() else {
        return false;
    };
    let already_exists = arr.iter().any(|item| {
        item.get("command")
            .and_then(Value::as_str)
            .is_some_and(is_hookwall_command)
    });
    if already_exists {
        return false;
    }
    let mut obj = Map::new();
    obj.insert("command".to_string(), Value::String(command.to_string()));
    arr.push(Value::Object(obj));
    true
}

/// Helper to remove only `hookwall` entries from a `hooks.<event>` command-object array.
pub fn remove_command_object_hook(hooks_obj: &mut Map<String, Value>, event_key: &str) -> bool {
    let Some(arr) = hooks_obj.get_mut(event_key).and_then(Value::as_array_mut) else {
        return false;
    };
    let before = arr.len();
    arr.retain(|item| {
        !item
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(is_hookwall_command)
    });
    arr.len() != before
}

/// True when `hooks.<event>` contains at least one `hookwall` command entry.
pub fn has_command_object_hook(hooks_obj: &Map<String, Value>, event_key: &str) -> bool {
    hooks_obj
        .get(event_key)
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(is_hookwall_command)
            })
        })
}

/// Shared simple block JSON helper when only `Decision::Block` requires structured output.
pub fn should_emit_block_json(report: &InspectionReport) -> bool {
    report.decision == Decision::Block
}
