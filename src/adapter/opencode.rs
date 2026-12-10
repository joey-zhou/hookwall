use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::adapter::{
    backup_existing_file, block_reason_summary, command_exists_in_path, format_guard_command,
    has_command_object_hook, merge_command_object_hook, read_json_object_or_empty,
    remove_command_object_hook, should_emit_block_json, write_json_object, AgentAdapter,
    InstallOutcome, UninstallOutcome,
};
use crate::event::{HookEvent, InspectionReport, Phase, SourceAgent};

/// Adapter for OpenCode (`~/.config/opencode/opencode.jsonc`).
pub struct OpenCodeAdapter;

const OPENCODE_HOOK_EVENTS: &[&str] = &["beforeToolCall", "afterToolCall"];

impl AgentAdapter for OpenCodeAdapter {
    fn agent(&self) -> SourceAgent {
        SourceAgent::OpenCode
    }

    fn display_name(&self) -> &'static str {
        "OpenCode"
    }

    fn config_path(&self, home: &Path, cwd: &Path) -> PathBuf {
        let global = home.join(".config").join("opencode").join("opencode.jsonc");
        if global.exists() {
            return global;
        }
        let local = cwd.join("opencode.jsonc");
        if local.exists() {
            return local;
        }
        global
    }

    fn detect_installed(&self, home: &Path, cwd: &Path) -> bool {
        home.join(".config").join("opencode").exists()
            || cwd.join("opencode.jsonc").exists()
            || command_exists_in_path("opencode")
    }

    fn is_wired(&self, home: &Path, cwd: &Path) -> bool {
        let path = self.config_path(home, cwd);
        let Ok(root) = read_json_object_or_empty(&path, true) else {
            return false;
        };
        let Some(hooks) = root.get("hooks").and_then(Value::as_object) else {
            return false;
        };
        OPENCODE_HOOK_EVENTS
            .iter()
            .any(|ev| has_command_object_hook(hooks, ev))
    }

    fn parse_event(&self, raw_json: &str) -> Result<HookEvent, String> {
        let cleaned = raw_json.trim_start_matches('\u{FEFF}');
        let raw: Value =
            serde_json::from_str(cleaned).map_err(|e| format!("invalid OpenCode JSON: {e}"))?;
        let mut event = HookEvent::from_json_str(cleaned, Some(SourceAgent::OpenCode))?;

        if let Some(obj) = raw.as_object() {
            // OpenCode hooks may place arguments under `args` / `input` and results under `result`.
            if let Some(args) = obj
                .get("args")
                .or_else(|| obj.get("input"))
                .and_then(Value::as_object)
            {
                if event.command.is_none() {
                    event.command = args
                        .get("command")
                        .or_else(|| args.get("cmd"))
                        .and_then(Value::as_str)
                        .map(String::from);
                }
                for key in ["filePath", "file_path", "path", "target"] {
                    if let Some(p) = args.get(key).and_then(Value::as_str) {
                        if !p.is_empty() && !event.target_paths.iter().any(|x| x == p) {
                            event.target_paths.push(p.to_string());
                        }
                    }
                }
                if event.content.is_none() {
                    event.content = args
                        .get("content")
                        .or_else(|| args.get("newString"))
                        .and_then(Value::as_str)
                        .map(String::from);
                }
            }
            if event.content.is_none() {
                if let Some(res) = obj.get("result").and_then(Value::as_str) {
                    event.content = Some(res.to_string());
                }
            }
            if let Some(ev_name) = obj
                .get("event")
                .or_else(|| obj.get("hook"))
                .and_then(Value::as_str)
            {
                if ev_name.eq_ignore_ascii_case("afterToolCall") {
                    event.phase = Phase::PostTool;
                }
            }
        }

        Ok(event)
    }

    fn format_response(&self, _event: &HookEvent, report: &InspectionReport) -> Option<String> {
        if !should_emit_block_json(report) {
            return None;
        }
        let body = json!({
            "allow": false,
            "action": "block",
            "reason": block_reason_summary(report),
        });
        serde_json::to_string(&body).ok()
    }

    fn install(
        &self,
        home: &Path,
        cwd: &Path,
        hookwall_bin: &str,
    ) -> Result<InstallOutcome, String> {
        let path = self.config_path(home, cwd);
        let mut root = read_json_object_or_empty(&path, true)?;
        let cmd = format_guard_command(hookwall_bin, "opencode");

        let hooks_val = root
            .entry("hooks".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let hooks = hooks_val
            .as_object_mut()
            .ok_or_else(|| format!("`hooks` in {} is not an object", path.display()))?;

        let mut changed = false;
        for &event_name in OPENCODE_HOOK_EVENTS {
            if merge_command_object_hook(hooks, event_name, &cmd) {
                changed = true;
            }
        }

        if !changed {
            return Ok(InstallOutcome {
                agent: self.agent(),
                changed: false,
                config_path: path,
                backup_path: None,
                detail: "already wired (beforeToolCall / afterToolCall)".to_string(),
            });
        }

        let backup_path = backup_existing_file(&path)?;
        write_json_object(&path, &root)?;

        Ok(InstallOutcome {
            agent: self.agent(),
            changed: true,
            config_path: path,
            backup_path,
            detail: "wired beforeToolCall & afterToolCall hooks".to_string(),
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

        let mut root = read_json_object_or_empty(&path, true)?;
        let mut changed = false;
        if let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) {
            for &event_name in OPENCODE_HOOK_EVENTS {
                if remove_command_object_hook(hooks, event_name) {
                    changed = true;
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
            detail: "removed hookwall hooks (preserved user settings)".to_string(),
        })
    }
}
