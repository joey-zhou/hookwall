use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::adapter::{
    backup_existing_file, block_reason_summary, command_exists_in_path, format_guard_command,
    has_command_object_hook, merge_command_object_hook, read_json_object_or_empty,
    remove_command_object_hook, should_emit_block_json, write_json_object, AgentAdapter,
    InstallOutcome, UninstallOutcome,
};
use crate::event::{HookEvent, InspectionReport, SourceAgent};

/// Adapter for Cursor (`~/.cursor/hooks.json`, `beforeShellExecution` / `beforeReadFile` / `afterFileEdit`).
pub struct CursorAdapter;

const CURSOR_HOOK_EVENTS: &[&str] = &["beforeShellExecution", "beforeReadFile", "afterFileEdit"];

impl AgentAdapter for CursorAdapter {
    fn agent(&self) -> SourceAgent {
        SourceAgent::Cursor
    }

    fn display_name(&self) -> &'static str {
        "Cursor"
    }

    fn config_path(&self, home: &Path, _cwd: &Path) -> PathBuf {
        home.join(".cursor").join("hooks.json")
    }

    fn detect_installed(&self, home: &Path, _cwd: &Path) -> bool {
        home.join(".cursor").exists() || command_exists_in_path("cursor")
    }

    fn is_wired(&self, home: &Path, cwd: &Path) -> bool {
        let path = self.config_path(home, cwd);
        let Ok(root) = read_json_object_or_empty(&path, false) else {
            return false;
        };
        let Some(hooks) = root.get("hooks").and_then(Value::as_object) else {
            return false;
        };
        CURSOR_HOOK_EVENTS
            .iter()
            .any(|ev| has_command_object_hook(hooks, ev))
    }

    fn parse_event(&self, raw_json: &str) -> Result<HookEvent, String> {
        HookEvent::from_json_str(raw_json, Some(SourceAgent::Cursor))
    }

    fn format_response(&self, _event: &HookEvent, report: &InspectionReport) -> Option<String> {
        if !should_emit_block_json(report) {
            return None;
        }
        let reason = block_reason_summary(report);
        let body = json!({
            "permission": "deny",
            "userMessage": reason,
            "agentMessage": format!("Action denied by hookwall security firewall: {reason}"),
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
        let mut root = read_json_object_or_empty(&path, false)?;
        let cmd = format_guard_command(hookwall_bin, "cursor");

        root.entry("version".to_string())
            .or_insert_with(|| json!(1));
        let hooks_val = root
            .entry("hooks".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let hooks = hooks_val
            .as_object_mut()
            .ok_or_else(|| format!("`hooks` in {} is not an object", path.display()))?;

        let mut changed = false;
        for &event_name in CURSOR_HOOK_EVENTS {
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
                detail: "already wired (beforeShellExecution / beforeReadFile)".to_string(),
            });
        }

        let backup_path = backup_existing_file(&path)?;
        write_json_object(&path, &root)?;

        Ok(InstallOutcome {
            agent: self.agent(),
            changed: true,
            config_path: path,
            backup_path,
            detail: "wired beforeShellExecution, beforeReadFile & afterFileEdit hooks".to_string(),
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
            for &event_name in CURSOR_HOOK_EVENTS {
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
            detail: "removed hookwall hooks (preserved user hooks)".to_string(),
        })
    }
}
