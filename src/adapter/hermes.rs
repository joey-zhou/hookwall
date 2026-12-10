use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::adapter::{
    backup_existing_file, block_reason_summary, command_exists_in_path, format_guard_command,
    has_command_object_hook, merge_command_object_hook, read_json_object_or_empty,
    remove_command_object_hook, should_emit_block_json, write_json_object, AgentAdapter,
    InstallOutcome, UninstallOutcome,
};
use crate::event::{HookEvent, InspectionReport, SourceAgent};

/// Adapter for Hermes Agent (`~/.hermes/hooks.json`, pre-tool / post-tool lifecycle middleware).
pub struct HermesAdapter;

const HERMES_HOOK_EVENTS: &[&str] = &["pre_tool", "post_tool"];

impl AgentAdapter for HermesAdapter {
    fn agent(&self) -> SourceAgent {
        SourceAgent::Hermes
    }

    fn display_name(&self) -> &'static str {
        "Hermes Agent"
    }

    fn config_path(&self, home: &Path, _cwd: &Path) -> PathBuf {
        home.join(".hermes").join("hooks.json")
    }

    fn detect_installed(&self, home: &Path, _cwd: &Path) -> bool {
        home.join(".hermes").exists() || command_exists_in_path("hermes")
    }

    fn is_wired(&self, home: &Path, cwd: &Path) -> bool {
        let path = self.config_path(home, cwd);
        let Ok(root) = read_json_object_or_empty(&path, false) else {
            return false;
        };
        let Some(hooks) = root.get("hooks").and_then(Value::as_object) else {
            return false;
        };
        HERMES_HOOK_EVENTS
            .iter()
            .any(|ev| has_command_object_hook(hooks, ev))
    }

    fn parse_event(&self, raw_json: &str) -> Result<HookEvent, String> {
        let cleaned = raw_json.trim_start_matches('\u{FEFF}');
        let raw: Value =
            serde_json::from_str(cleaned).map_err(|e| format!("invalid Hermes JSON: {e}"))?;
        let mut event = HookEvent::from_json_str(cleaned, Some(SourceAgent::Hermes))?;

        if let Some(obj) = raw.as_object() {
            if let Some(args) = obj.get("arguments").and_then(Value::as_object) {
                if event.command.is_none() {
                    event.command = args
                        .get("command")
                        .or_else(|| args.get("cmd"))
                        .and_then(Value::as_str)
                        .map(String::from);
                }
                for key in ["path", "file_path", "target"] {
                    if let Some(p) = args.get(key).and_then(Value::as_str) {
                        if !p.is_empty() && !event.target_paths.iter().any(|x| x == p) {
                            event.target_paths.push(p.to_string());
                        }
                    }
                }
                if event.content.is_none() {
                    event.content = args
                        .get("content")
                        .or_else(|| args.get("text"))
                        .and_then(Value::as_str)
                        .map(String::from);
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
            "decision": "block",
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
        let mut root = read_json_object_or_empty(&path, false)?;
        let cmd = format_guard_command(hookwall_bin, "hermes");

        let hooks_val = root
            .entry("hooks".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let hooks = hooks_val
            .as_object_mut()
            .ok_or_else(|| format!("`hooks` in {} is not an object", path.display()))?;

        let mut changed = false;
        for &event_name in HERMES_HOOK_EVENTS {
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
                detail: "already wired (pre_tool / post_tool)".to_string(),
            });
        }

        let backup_path = backup_existing_file(&path)?;
        write_json_object(&path, &root)?;

        Ok(InstallOutcome {
            agent: self.agent(),
            changed: true,
            config_path: path,
            backup_path,
            detail: "wired pre_tool & post_tool lifecycle hooks".to_string(),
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
            for &event_name in HERMES_HOOK_EVENTS {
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
