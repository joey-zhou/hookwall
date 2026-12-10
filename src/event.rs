use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Supported AI coding agents whose lifecycle hooks normalize into `HookEvent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SourceAgent {
    #[serde(alias = "claude", alias = "claude_code")]
    ClaudeCode,
    #[serde(alias = "open_code")]
    OpenCode,
    Cursor,
    Codex,
    Hermes,
    #[serde(alias = "open_claw")]
    OpenClaw,
    #[default]
    Generic,
}

impl SourceAgent {
    pub fn from_cli(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claude_code" => Self::ClaudeCode,
            "opencode" | "open-code" | "open_code" => Self::OpenCode,
            "cursor" => Self::Cursor,
            "codex" | "codex-cli" => Self::Codex,
            "hermes" | "hermes-agent" => Self::Hermes,
            "openclaw" | "open-claw" | "open_claw" => Self::OpenClaw,
            _ => Self::Generic,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::OpenCode => "opencode",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::Hermes => "hermes",
            Self::OpenClaw => "openclaw",
            Self::Generic => "generic",
        }
    }
}

/// Lifecycle phase of a tool or content inspection event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    #[default]
    #[serde(alias = "PreToolUse", alias = "before_tool_call")]
    PreTool,
    #[serde(
        alias = "PostToolUse",
        alias = "tool_result_persist",
        alias = "message_received"
    )]
    PostTool,
    #[serde(alias = "beforeReadFile")]
    FileRead,
    #[serde(alias = "beforeWriteFile", alias = "beforeEditFile")]
    FileWrite,
    #[serde(alias = "beforeShellExecution")]
    ShellExec,
}

/// Canonical hook event normalized from any agent payload or CLI invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct HookEvent {
    #[serde(default)]
    pub agent: SourceAgent,
    #[serde(default)]
    pub phase: Phase,
    #[serde(default)]
    pub tool_name: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub target_paths: Vec<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub raw_payload: Option<Value>,
}

impl HookEvent {
    /// Parse either canonical `HookEvent` JSON or common native agent hook envelopes.
    pub fn from_json_str(input: &str, agent_hint: Option<SourceAgent>) -> Result<Self, String> {
        let cleaned = input.trim_start_matches('\u{FEFF}');
        let raw: Value =
            serde_json::from_str(cleaned).map_err(|err| format!("invalid JSON payload: {err}"))?;
        let obj = raw
            .as_object()
            .ok_or_else(|| "hook payload must be a JSON object".to_string())?;

        // Fast path when canonical fields are explicitly provided without nested `tool_input`.
        let has_native_envelope = obj.contains_key("hook_event_name")
            || obj.contains_key("tool_input")
            || obj.contains_key("tool_response");

        let mut event = if !has_native_envelope {
            serde_json::from_value::<HookEvent>(raw.clone()).unwrap_or_default()
        } else {
            HookEvent::default()
        };

        if let Some(hint) = agent_hint {
            if event.agent == SourceAgent::Generic {
                event.agent = hint;
            }
        }

        if event.cwd.is_none() {
            event.cwd = get_string(obj, &["cwd", "workspace", "working_directory"]);
        }

        if event.tool_name.is_empty() {
            if let Some(name) = get_string(obj, &["tool_name", "tool", "name"]) {
                event.tool_name = name;
            }
        }

        // Infer phase from native event name or tool name when not already explicit.
        if has_native_envelope || event.phase == Phase::PreTool {
            if let Some(hook_name) = get_string(obj, &["hook_event_name", "event", "hook"]) {
                event.phase = infer_phase_from_hook(&hook_name, &event.tool_name);
            } else if !event.tool_name.is_empty() {
                event.phase = infer_phase_from_tool(&event.tool_name, event.phase);
            }
        }

        // Extract command, file paths, and text content from native `tool_input` / `tool_response`.
        if let Some(tool_input) = obj.get("tool_input").and_then(Value::as_object) {
            if event.command.is_none() {
                event.command = get_string(tool_input, &["command", "cmd", "script"]);
            }
            for key in [
                "file_path",
                "path",
                "target_path",
                "notebook_path",
                "file",
                "destination",
            ] {
                if let Some(path) = tool_input.get(key).and_then(Value::as_str) {
                    push_unique(&mut event.target_paths, path);
                }
            }
            if let Some(paths) = tool_input.get("paths").and_then(Value::as_array) {
                for path in paths.iter().filter_map(Value::as_str) {
                    push_unique(&mut event.target_paths, path);
                }
            }
            if event.content.is_none() {
                event.content = get_string(
                    tool_input,
                    &["content", "new_string", "text", "body", "patch", "input"],
                );
            }
        }

        if event.command.is_none() {
            event.command = get_string(obj, &["command", "cmd"]);
        }
        if let Some(path) = get_string(obj, &["file_path", "path", "file"]) {
            push_unique(&mut event.target_paths, &path);
        }
        if event.content.is_none() {
            if let Some(resp) = obj.get("tool_response") {
                event.content = extract_text_value(resp);
            } else if let Some(text) = get_string(obj, &["content", "output", "text", "message"]) {
                event.content = Some(text);
            }
        }

        // Final phase refinement when only command or target paths were supplied.
        if event.phase == Phase::PreTool {
            if event.command.is_some() && event.tool_name.is_empty() {
                event.phase = Phase::ShellExec;
            } else {
                event.phase = infer_phase_from_tool(&event.tool_name, event.phase);
            }
        }

        event.raw_payload = Some(raw);
        Ok(event)
    }

    /// True when the event represents a file write, edit, or creation operation.
    pub fn is_write_phase(&self) -> bool {
        if self.phase == Phase::FileWrite {
            return true;
        }
        is_write_tool(&self.tool_name)
    }

    /// True when the event represents a file read or inspection operation.
    pub fn is_read_phase(&self) -> bool {
        if self.phase == Phase::FileRead {
            return true;
        }
        is_read_tool(&self.tool_name)
    }
}

/// Severity level of an individual security finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Security threat category for grouping findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    UnicodeInjection,
    ChainDrop,
    SecretAccess,
    ShellExfiltration,
    DestructiveCommand,
    PackageSupplyChain,
    SemanticInjection,
}

/// A single actionable security finding emitted by an inspector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub category: ThreatCategory,
    pub severity: Severity,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_payload: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Final enforcement decision derived from all findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Warn,
    Block,
}

impl Decision {
    /// Derive the strictest decision from a set of findings.
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut decision = Self::Allow;
        for finding in findings {
            match finding.severity {
                Severity::Critical | Severity::High => return Self::Block,
                Severity::Medium => decision = Self::Warn,
                Severity::Low | Severity::Info => {}
            }
        }
        decision
    }

    pub fn exit_code(self) -> u8 {
        match self {
            Self::Allow | Self::Warn => 0,
            Self::Block => 2,
        }
    }
}

/// Full result returned by running the inspection pipeline on an event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionReport {
    pub decision: Decision,
    pub findings: Vec<Finding>,
    pub elapsed_us: u64,
}

fn get_string(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = map.get(*key).and_then(Value::as_str) {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn extract_text_value(val: &Value) -> Option<String> {
    match val {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Object(map) => get_string(map, &["content", "stdout", "text", "output", "body"])
            .or_else(|| Some(val.to_string())),
        Value::Array(_) => Some(val.to_string()),
        _ => None,
    }
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !item.is_empty() && !list.iter().any(|existing| existing == item) {
        list.push(item.to_string());
    }
}

fn infer_phase_from_hook(hook_name: &str, tool_name: &str) -> Phase {
    match hook_name.to_ascii_lowercase().as_str() {
        "posttooluse" | "post_tool" | "tool_result_persist" | "message_received" => Phase::PostTool,
        "beforeshellexecution" | "shell_exec" => Phase::ShellExec,
        "beforereadfile" | "file_read" => Phase::FileRead,
        "beforewritefile" | "beforeeditfile" | "file_write" => Phase::FileWrite,
        _ => infer_phase_from_tool(tool_name, Phase::PreTool),
    }
}

fn infer_phase_from_tool(tool_name: &str, fallback: Phase) -> Phase {
    if is_write_tool(tool_name) {
        Phase::FileWrite
    } else if is_read_tool(tool_name) {
        Phase::FileRead
    } else if is_shell_tool(tool_name) {
        Phase::ShellExec
    } else {
        fallback
    }
}

fn is_write_tool(tool_name: &str) -> bool {
    matches!(
        tool_name.to_ascii_lowercase().as_str(),
        "write"
            | "edit"
            | "multiedit"
            | "write_file"
            | "edit_file"
            | "create_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "apply_patch"
            | "notebookedit"
            | "str_replace_editor"
            | "patch"
    )
}

fn is_read_tool(tool_name: &str) -> bool {
    matches!(
        tool_name.to_ascii_lowercase().as_str(),
        "read" | "read_file" | "view_file" | "cat" | "grep" | "glob" | "open_file"
    )
}

fn is_shell_tool(tool_name: &str) -> bool {
    matches!(
        tool_name.to_ascii_lowercase().as_str(),
        "bash"
            | "sh"
            | "zsh"
            | "shell"
            | "run_command"
            | "execute_command"
            | "terminal"
            | "exec"
            | "powershell"
    )
}
