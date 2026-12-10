use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::adapter::{
    backup_existing_file, block_reason_summary, command_exists_in_path, format_guard_command,
    is_hookwall_command, read_json_object_or_empty, should_emit_block_json, write_json_object,
    AgentAdapter, InstallOutcome, UninstallOutcome,
};
use crate::event::{HookEvent, InspectionReport, Phase, SourceAgent};

/// Adapter for Claude Code (`~/.claude/settings.json`, `PreToolUse` / `PostToolUse`).
pub struct ClaudeAdapter;

const CLAUDE_HOOK_EVENTS: &[&str] = &["PreToolUse", "PostToolUse"];

impl AgentAdapter for ClaudeAdapter {
    fn agent(&self) -> SourceAgent {
        SourceAgent::ClaudeCode
    }

    fn display_name(&self) -> &'static str {
        "Claude Code"
    }

    fn config_path(&self, home: &Path, _cwd: &Path) -> PathBuf {
        home.join(".claude").join("settings.json")
    }

    fn detect_installed(&self, home: &Path, _cwd: &Path) -> bool {
        home.join(".claude").exists() || command_exists_in_path("claude")
    }

    fn is_wired(&self, home: &Path, cwd: &Path) -> bool {
        let path = self.config_path(home, cwd);
        let Ok(root) = read_json_object_or_empty(&path, false) else {
            return false;
        };
        let Some(hooks) = root.get("hooks").and_then(Value::as_object) else {
            return false;
        };
        CLAUDE_HOOK_EVENTS
            .iter()
            .any(|event| claude_event_has_hookwall(hooks, event))
    }

    fn parse_event(&self, raw_json: &str) -> Result<HookEvent, String> {
        HookEvent::from_json_str(raw_json, Some(SourceAgent::ClaudeCode))
    }

    fn format_response(&self, event: &HookEvent, report: &InspectionReport) -> Option<String> {
        if !should_emit_block_json(report) {
            return None;
        }
        let reason = block_reason_summary(report);
        let body = if event.phase == Phase::PostTool {
            json!({
                "decision": "block",
                "reason": reason,
            })
        } else {
            json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            })
        };
        serde_json::to_string(&body).ok()
    }

    fn install(
        &self,
        home: &Path,
        cwd: &Path,
        hookwall_bin: &str,
    ) -> Result<InstallOutcome, String> {
        let path = self.config_path(home, cwd);
        let mut root = read_json_object_or_empty(&path, false)?;
        let cmd = format_guard_command(hookwall_bin, "claude");

        let hooks_val = root
            .entry("hooks".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let hooks = hooks_val
            .as_object_mut()
            .ok_or_else(|| format!("`hooks` in {} is not a JSON object", path.display()))?;

        let mut changed = false;
        for &event_name in CLAUDE_HOOK_EVENTS {
            if !claude_event_has_hookwall(hooks, event_name) {
                let list_val = hooks
                    .entry(event_name.to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                let list = list_val.as_array_mut().ok_or_else(|| {
                    format!("`hooks.{event_name}` in {} is not an array", path.display())
                })?;
                list.push(json!({
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": cmd,
                        }
                    ]
                }));
                changed = true;
            }
        }

        if !changed {
            return Ok(InstallOutcome {
                agent: self.agent(),
                changed: false,
                config_path: path,
                backup_path: None,
                detail: "already wired (PreToolUse / PostToolUse)".to_string(),
            });
        }

        let backup_path = backup_existing_file(&path)?;
        write_json_object(&path, &root)?;

        Ok(InstallOutcome {
            agent: self.agent(),
            changed: true,
            config_path: path,
            backup_path,
            detail: "wired PreToolUse & PostToolUse hooks".to_string(),
        })
    }

    fn uninstall(&self, home: &Path, cwd: &Path) -> Result<UninstallOutcome, String> {
        let path = self.config_path(home, cwd);
        if !path.exists() {
            return Ok(UninstallOutcome {
                agent: self.agent(),
                changed: false,
                config_path: path,
                backup_path: None,
                detail: "config file not present".to_string(),
            });
        }

        let mut root = read_json_object_or_empty(&path, false)?;
        let mut changed = false;

        if let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) {
            for &event_name in CLAUDE_HOOK_EVENTS {
                if let Some(matchers) = hooks.get_mut(event_name).and_then(Value::as_array_mut) {
                    let before_matchers = matchers.len();
                    for matcher_obj in matchers.iter_mut() {
                        if let Some(inner_hooks) =
                            matcher_obj.get_mut("hooks").and_then(Value::as_array_mut)
                        {
                            let before_inner = inner_hooks.len();
                            inner_hooks.retain(|h| {
                                !h.get("command")
                                    .and_then(Value::as_str)
                                    .is_some_and(is_hookwall_command)
                            });
                            if inner_hooks.len() != before_inner {
                                changed = true;
                            }
                        }
                    }
                    // Drop matcher wrappers that became empty after removing hookwall entries.
                    matchers.retain(|m| {
                        m.get("hooks")
                            .and_then(Value::as_array)
                            .is_none_or(|arr| !arr.is_empty())
                    });
                    if matchers.len() != before_matchers {
                        changed = true;
                    }
                }
            }
        }

        if !changed {
            return Ok(UninstallOutcome {
                agent: self.agent(),
                changed: false,
                config_path: path,
                backup_path: None,
                detail: "no hookwall entries found".to_string(),
            });
        }

        let backup_path = backup_existing_file(&path)?;
        write_json_object(&path, &root)?;

        Ok(UninstallOutcome {
            agent: self.agent(),
            changed: true,
            config_path: path,
            backup_path,
            detail: "removed hookwall hooks (preserved user hooks)".to_string(),
        })
    }
}

fn claude_event_has_hookwall(hooks: &Map<String, Value>, event_name: &str) -> bool {
    hooks
        .get(event_name)
        .and_then(Value::as_array)
        .is_some_and(|matchers| {
            matchers.iter().any(|matcher| {
                matcher
                    .get("hooks")
                    .and_then(Value::as_array)
                    .is_some_and(|inner| {
                        inner.iter().any(|h| {
                            h.get("command")
                                .and_then(Value::as_str)
                                .is_some_and(is_hookwall_command)
                        })
                    })
            })
        })
}
