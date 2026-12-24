pub mod markdown;
pub mod pathguard;
pub mod pkgcheck;
pub mod shell;
pub mod unicode;

use std::time::Instant;

use crate::event::{Decision, Finding, HookEvent, InspectionReport};
use crate::inspect::markdown::{inspect_markdown, is_markdown_path};
use crate::inspect::pathguard::{inspect_path, PathAccess, PathContext};
use crate::inspect::pkgcheck::{inspect_package_command, PkgCheckConfig};
use crate::inspect::shell::inspect_shell;
use crate::inspect::unicode::inspect_text;
use crate::policy::PolicyConfig;
use crate::semantic::{LoopbackSemanticClient, SemanticChecker, SemanticConfig};

/// Runtime options controlling deterministic inspectors and optional semantic escalation.
#[derive(Debug, Clone)]
pub struct InspectOptions {
    pub path_ctx: PathContext,
    pub pkg_config: PkgCheckConfig,
    pub semantic: SemanticConfig,
}

impl InspectOptions {
    pub fn for_event(event: &HookEvent, offline: bool) -> Self {
        let mut pkg_config = PkgCheckConfig::default();
        if offline {
            pkg_config.enable_network = false;
        }
        Self {
            path_ctx: PathContext::current(event.cwd.as_deref()),
            pkg_config,
            semantic: SemanticConfig::default(),
        }
    }

    pub fn from_policy(event: &HookEvent, policy: &PolicyConfig, offline: bool) -> Self {
        let mut pkg_config = PkgCheckConfig::default();
        if offline || !policy.network_pkg_check {
            pkg_config.enable_network = false;
        }
        Self {
            path_ctx: PathContext::current(event.cwd.as_deref()),
            pkg_config,
            semantic: policy.semantic.clone(),
        }
    }
}

/// Run the full deterministic `<5ms` hot-path inspection pipeline using default policy thresholds.
pub fn inspect_event(event: &HookEvent, opts: &InspectOptions) -> InspectionReport {
    inspect_event_with_policy(event, opts, &PolicyConfig::default())
}

/// Run the full deterministic pipeline and evaluate findings against user `PolicyConfig`.
pub fn inspect_event_with_policy(
    event: &HookEvent,
    opts: &InspectOptions,
    policy: &PolicyConfig,
) -> InspectionReport {
    let started = Instant::now();
    let mut findings: Vec<Finding> = Vec::new();

    // 1. Unicode Tag / BiDi / invisible smuggling inspection across content, command, and paths.
    if let Some(ref content) = event.content {
        let source = event.target_paths.first().map(String::as_str).unwrap_or(
            if event.tool_name.is_empty() {
                "content"
            } else {
                event.tool_name.as_str()
            },
        );
        findings.extend(inspect_text(content, source));
        if is_markdown_path(source) {
            findings.extend(inspect_markdown(content, source));
        }
    }
    if let Some(ref cmd) = event.command {
        findings.extend(inspect_text(cmd, "shell_command"));
    }
    for path in &event.target_paths {
        findings.extend(inspect_text(path, "target_path"));
    }

    // 2. ChainDrop write protection & secret file access protection.
    if !event.target_paths.is_empty() {
        let access = if event.is_write_phase() {
            PathAccess::Write
        } else {
            PathAccess::Read
        };
        for path in &event.target_paths {
            findings.extend(inspect_path(path, access, &opts.path_ctx));
        }
    }

    // 3. Shell exfiltration, destructive command, and Slopsquatting package installation checks.
    if let Some(ref cmd) = event.command {
        findings.extend(inspect_shell(cmd, &opts.path_ctx));
        findings.extend(inspect_package_command(cmd, &opts.pkg_config));
    }

    // 4. Optional local loopback ONNX semantic escalation (disabled by default; fail-open).
    let (mut decision, mut evaluated) = policy.evaluate(event, findings);
    if decision != Decision::Block && opts.semantic.enabled {
        if let Some(ref content) = event.content {
            if let Ok(client) = LoopbackSemanticClient::new(opts.semantic.clone()) {
                let source = event
                    .target_paths
                    .first()
                    .map(String::as_str)
                    .unwrap_or("tool_output");
                if let Ok(Some(semantic_finding)) = client.check_text(content, source) {
                    evaluated.push(semantic_finding);
                    let (new_decision, new_findings) = policy.evaluate(event, evaluated);
                    decision = new_decision;
                    evaluated = new_findings;
                }
            }
        }
    }

    let elapsed_us = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
    InspectionReport {
        decision,
        findings: evaluated,
        elapsed_us,
    }
}
