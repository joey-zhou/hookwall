#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

use hookwall::adapter::{
    adapter_for, all_adapters, probe_extra_agents, AgentAdapter, AgentHookStatus,
};
use hookwall::event::{Decision, HookEvent, Phase, SourceAgent};
use hookwall::inspect::pathguard::detect_home_dir;
use hookwall::inspect::{inspect_event_with_policy, InspectOptions};
use hookwall::mcp::{run_stdio_proxy, McpProxyConfig};
use hookwall::policy::{
    append_audit_record, default_config_toml, format_unix_utc, looks_like_rule_id,
    read_audit_records, update_allowlist, verify_audit_chain, AllowKind, AllowMutation,
    PolicyConfig,
};
use hookwall::scan::{render_github_annotations, render_sarif_report, scan_path};
use hookwall::semantic::probe_sidecar;
use hookwall::ui::{
    color_enabled, render_doctor_report, render_guard_alert, render_scan_report, AuditDoctorStatus,
    BenchmarkDoctorStatus, DoctorReport, PolicyDoctorStatus,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(command) = args.first() else {
        print_usage();
        return ExitCode::FAILURE;
    };

    match command.as_str() {
        "version" | "-v" | "--version" => {
            println!("hookwall {VERSION}");
            ExitCode::SUCCESS
        }
        "help" | "-h" | "--help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        "guard" => run_guard(&args[1..]),
        "scan" => run_scan(&args[1..]),
        "allow" => run_allow(&args[1..]),
        "audit" => run_audit(&args[1..]),
        "mcp-proxy" => run_mcp_proxy(&args[1..]),
        "init" => run_init(&args[1..]),
        "uninstall" => run_uninstall(&args[1..]),
        "doctor" => run_doctor(&args[1..]),
        other => {
            eprintln!("[hookwall] unknown command: {other}\n");
            print_usage();
            ExitCode::FAILURE
        }
    }
}

fn run_guard(args: &[String]) -> ExitCode {
    let mut agent_hint: Option<SourceAgent> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut audit_path: Option<PathBuf> = None;
    let mut offline = false;
    let mut no_audit = false;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" | "-a" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --agent requires a value");
                    return ExitCode::FAILURE;
                };
                agent_hint = Some(SourceAgent::from_cli(val));
                i += 2;
                continue;
            }
            "--config" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --config requires a path");
                    return ExitCode::FAILURE;
                };
                config_path = Some(PathBuf::from(val));
                i += 2;
                continue;
            }
            "--audit-log" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --audit-log requires a path");
                    return ExitCode::FAILURE;
                };
                audit_path = Some(PathBuf::from(val));
                i += 2;
                continue;
            }
            "--offline" => offline = true,
            "--no-audit" => no_audit = true,
            "--json" => json_output = true,
            "-h" | "--help" => {
                println!(
                    "Usage: hookwall guard [--agent <claude|opencode|cursor|openclaw|codex|hermes>] [--config <path>] [--audit-log <path>] [--offline] [--no-audit] [--json]\n\
                     Reads a hook JSON payload from stdin, evaluates deterministic security rules & policy, and exits 0 (allow) or 2 (block)."
                );
                return ExitCode::SUCCESS;
            }
            unknown => {
                eprintln!("[hookwall] unknown guard flag: {unknown}");
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }

    let policy = match config_path.as_deref() {
        Some(path) => PolicyConfig::load_from_path(path),
        None => PolicyConfig::load_default(),
    };
    let policy = match policy {
        Ok(p) => p,
        Err(err) => {
            eprintln!("[hookwall] policy warning: {err}");
            PolicyConfig::default()
        }
    };

    let mut stdin_buf = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut stdin_buf) {
        eprintln!("[hookwall] failed to read stdin: {err}");
        return if policy.fail_open {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    if stdin_buf.trim().is_empty() {
        return ExitCode::SUCCESS;
    }

    let adapter = agent_hint.and_then(adapter_for);
    let event_res = match adapter.as_deref() {
        Some(adp) => adp.parse_event(&stdin_buf),
        None => HookEvent::from_json_str(&stdin_buf, agent_hint),
    };
    let event = match event_res {
        Ok(ev) => ev,
        Err(err) => {
            eprintln!("[hookwall] {err}");
            return if policy.fail_open {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
    };

    let opts = InspectOptions::from_policy(&event, &policy, offline);
    let report = inspect_event_with_policy(&event, &opts, &policy);

    if policy.audit_enabled && !no_audit {
        if let Some(log_path) = audit_path.or_else(PolicyConfig::default_audit_path) {
            let _ = append_audit_record(
                &log_path,
                &event,
                report.decision,
                &report.findings,
                report.elapsed_us,
            );
        }
    }

    if json_output {
        if let Ok(serialized) = serde_json::to_string_pretty(&report) {
            println!("{serialized}");
        }
    } else {
        if !report.findings.is_empty() {
            let alert = render_guard_alert(&event, &report, color_enabled());
            eprint!("{alert}");
        }
        if report.decision == Decision::Block {
            let response_adapter = adapter.or_else(|| adapter_for(event.agent));
            if let Some(adp) = response_adapter {
                if let Some(block_json) = adp.format_response(&event, &report) {
                    println!("{block_json}");
                }
            }
        }
    }

    ExitCode::from(report.decision.exit_code())
}

enum ScanFormat {
    Text,
    Json,
    GitHub,
    Sarif,
}

fn run_scan(args: &[String]) -> ExitCode {
    let mut target: Option<&str> = None;
    let mut format = ScanFormat::Text;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => format = ScanFormat::Json,
            "--format" | "-f" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --format requires one of: text, json, github, sarif");
                    return ExitCode::FAILURE;
                };
                format = match val.to_ascii_lowercase().as_str() {
                    "text" => ScanFormat::Text,
                    "json" => ScanFormat::Json,
                    "github" | "gha" => ScanFormat::GitHub,
                    "sarif" => ScanFormat::Sarif,
                    other => {
                        eprintln!(
                            "[hookwall] unknown scan format `{other}` (expected: text, json, github, sarif)"
                        );
                        return ExitCode::FAILURE;
                    }
                };
                i += 2;
                continue;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: hookwall scan <path> [--format <text|json|github|sarif>] [--json]\n\
                     Recursively scans a file or repository for hidden Unicode payloads, Markdown comment/image injections, and unsafe agent/Git configs."
                );
                return ExitCode::SUCCESS;
            }
            flag if flag.starts_with('-') => {
                eprintln!("[hookwall] unknown scan flag: {flag}");
                return ExitCode::FAILURE;
            }
            path => target = Some(path),
        }
        i += 1;
    }

    let target_path = Path::new(target.unwrap_or("."));
    let report = match scan_path(target_path) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("[hookwall] {err}");
            return ExitCode::FAILURE;
        }
    };

    match format {
        ScanFormat::Text => {
            let rendered = render_scan_report(&report, color_enabled());
            if report.findings.is_empty() {
                print!("{rendered}");
            } else {
                eprint!("{rendered}");
            }
        }
        ScanFormat::Json => {
            if let Ok(serialized) = serde_json::to_string_pretty(&report) {
                println!("{serialized}");
            }
        }
        ScanFormat::GitHub => {
            print!("{}", render_github_annotations(&report));
        }
        ScanFormat::Sarif => {
            println!("{}", render_sarif_report(&report));
        }
    }

    if report.findings.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn run_init(args: &[String]) -> ExitCode {
    let mut selected_agent: Option<String> = None;
    let mut dry_run = false;
    let mut skip_config = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" | "-a" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --agent requires a value (or `all`)");
                    return ExitCode::FAILURE;
                };
                selected_agent = Some(val.clone());
                i += 2;
                continue;
            }
            "--dry-run" => dry_run = true,
            "--no-config" => skip_config = true,
            "-h" | "--help" => {
                println!(
                    "Usage: hookwall init [--agent <claude|opencode|cursor|openclaw|codex|hermes|all>] [--dry-run] [--no-config]\n\
                     Auto-detects installed coding agents, creates timestamped .bak backups, and attaches hookwall lifecycle hooks."
                );
                return ExitCode::SUCCESS;
            }
            unknown => {
                eprintln!("[hookwall] unknown init flag: {unknown}");
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }

    let Some(home) = detect_home_dir() else {
        eprintln!("[hookwall] unable to determine user home directory");
        return ExitCode::FAILURE;
    };
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let hookwall_bin = resolve_hookwall_bin();

    // Create default `~/.hookwall/config.toml` if absent (never overwrite user config).
    if !skip_config && !dry_run {
        let cfg_path = home.join(".hookwall").join("config.toml");
        if !cfg_path.exists() {
            if let Some(parent) = cfg_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::write(&cfg_path, default_config_toml()).is_ok() {
                println!("[hookwall] Created default policy: {}", cfg_path.display());
            }
        }
    }

    let targets = select_target_adapters(selected_agent.as_deref(), &home, &cwd, true);
    if targets.is_empty() {
        println!(
            "[hookwall] No supported coding agents auto-detected. Use `hookwall init --agent <claude|opencode|cursor|openclaw|codex|hermes|all>` to wire explicitly."
        );
        return ExitCode::SUCCESS;
    }

    let mut had_error = false;
    for adapter in targets {
        let cfg_path = adapter.config_path(&home, &cwd);
        if dry_run {
            let status = if adapter.is_wired(&home, &cwd) {
                "already wired"
            } else {
                "would wire (with .bak backup if file exists)"
            };
            println!(
                "[hookwall] [dry-run] {:<12} -> {} ({status})",
                adapter.display_name(),
                cfg_path.display()
            );
            continue;
        }

        match adapter.install(&home, &cwd, &hookwall_bin) {
            Ok(outcome) => {
                let bak_note = outcome
                    .backup_path
                    .as_ref()
                    .map(|b| format!(" [backup: {}]", b.display()))
                    .unwrap_or_default();
                let tag = if outcome.changed { "WIRED" } else { "OK" };
                println!(
                    "[hookwall] [{tag:<5}] {:<12} -> {} ({}){bak_note}",
                    adapter.display_name(),
                    outcome.config_path.display(),
                    outcome.detail
                );
            }
            Err(err) => {
                had_error = true;
                eprintln!("[hookwall] [ERROR] {:<12} -> {err}", adapter.display_name());
            }
        }
    }

    if had_error {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run_uninstall(args: &[String]) -> ExitCode {
    let mut selected_agent: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" | "-a" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --agent requires a value (or `all`)");
                    return ExitCode::FAILURE;
                };
                selected_agent = Some(val.clone());
                i += 2;
                continue;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: hookwall uninstall [--agent <claude|opencode|cursor|openclaw|codex|hermes|all>]\n\
                     Cleanly removes hookwall hooks while preserving all other user hooks and creating .bak backups."
                );
                return ExitCode::SUCCESS;
            }
            unknown => {
                eprintln!("[hookwall] unknown uninstall flag: {unknown}");
                return ExitCode::FAILURE;
            }
        }
    }

    let Some(home) = detect_home_dir() else {
        eprintln!("[hookwall] unable to determine user home directory");
        return ExitCode::FAILURE;
    };
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let targets = select_target_adapters(selected_agent.as_deref(), &home, &cwd, false);
    let mut removed_any = false;
    let mut had_error = false;

    for adapter in targets {
        match adapter.uninstall(&home, &cwd) {
            Ok(outcome) => {
                if outcome.changed {
                    removed_any = true;
                    let bak_note = outcome
                        .backup_path
                        .as_ref()
                        .map(|b| format!(" [backup: {}]", b.display()))
                        .unwrap_or_default();
                    println!(
                        "[hookwall] [REMOVED] {:<12} -> {} ({}){bak_note}",
                        adapter.display_name(),
                        outcome.config_path.display(),
                        outcome.detail
                    );
                } else if selected_agent.is_some() {
                    println!(
                        "[hookwall] [SKIP   ] {:<12} -> {} ({})",
                        adapter.display_name(),
                        outcome.config_path.display(),
                        outcome.detail
                    );
                }
            }
            Err(err) => {
                had_error = true;
                eprintln!(
                    "[hookwall] [ERROR  ] {:<12} -> {err}",
                    adapter.display_name()
                );
            }
        }
    }

    if !removed_any && selected_agent.is_none() && !had_error {
        println!("[hookwall] No wired hookwall agent hooks found to remove.");
    }

    if had_error {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run_doctor(args: &[String]) -> ExitCode {
    let mut config_override: Option<PathBuf> = None;
    let mut audit_override: Option<PathBuf> = None;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --config requires a path");
                    return ExitCode::FAILURE;
                };
                config_override = Some(PathBuf::from(val));
                i += 2;
                continue;
            }
            "--audit-log" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --audit-log requires a path");
                    return ExitCode::FAILURE;
                };
                audit_override = Some(PathBuf::from(val));
                i += 2;
                continue;
            }
            "--json" => {
                json_output = true;
                i += 1;
                continue;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: hookwall doctor [--config <path>] [--audit-log <path>] [--json]\n\
                     Verifies agent hook installations (managed + Windsurf/Cline/Gemini CLI probes), policy validity, workspace profiles, SHA-256 audit chain integrity, optional loopback ONNX sidecar health, and hot-path latency."
                );
                return ExitCode::SUCCESS;
            }
            unknown => {
                eprintln!("[hookwall] unknown doctor flag: {unknown}");
                return ExitCode::FAILURE;
            }
        }
    }

    let Some(home) = detect_home_dir() else {
        eprintln!("[hookwall] unable to determine user home directory");
        return ExitCode::FAILURE;
    };
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    // 1. Collect 6 managed adapters + read-only probes for Windsurf / Cline / Gemini CLI.
    let mut agents: Vec<AgentHookStatus> = all_adapters()
        .into_iter()
        .map(|adapter| AgentHookStatus {
            name: adapter.display_name().to_string(),
            detected: adapter.detect_installed(&home, &cwd),
            hooked: adapter.is_wired(&home, &cwd),
            managed: true,
            config_path: adapter.config_path(&home, &cwd).display().to_string(),
        })
        .collect();
    agents.extend(probe_extra_agents(&home, &cwd));

    // 2. Policy configuration syntax & semantic validation.
    let mut healthy = true;
    let cfg_path = config_override.or_else(PolicyConfig::default_config_path);
    let mut loaded_policy = PolicyConfig::default();
    let policy_status = match cfg_path.as_deref() {
        Some(path) => match PolicyConfig::load_from_path(path).and_then(|p| {
            p.validate()?;
            Ok(p)
        }) {
            Ok(policy) => {
                let state = if path.exists() {
                    "loaded"
                } else {
                    "default (file not created yet)"
                };
                let status = PolicyDoctorStatus {
                    path: path.display().to_string(),
                    state: state.to_string(),
                    valid: true,
                    error: None,
                    mode: if policy.enforce { "enforce" } else { "audit" }.to_string(),
                    fail_open: policy.fail_open,
                    min_block_severity: policy.min_block_severity.as_str().to_string(),
                    allowlist_paths: policy.allowlist.paths.len(),
                    allowlist_domains: policy.allowlist.domains.len(),
                    allowlist_rules: policy.allowlist.rules.len(),
                    allowlist_packages: policy.allowlist.packages.len(),
                    workspace_profiles: policy.workspace_profiles.keys().cloned().collect(),
                };
                loaded_policy = policy;
                status
            }
            Err(err) => {
                healthy = false;
                PolicyDoctorStatus {
                    path: path.display().to_string(),
                    state: "error".to_string(),
                    valid: false,
                    error: Some(err),
                    mode: "unknown".to_string(),
                    fail_open: false,
                    min_block_severity: "unknown".to_string(),
                    allowlist_paths: 0,
                    allowlist_domains: 0,
                    allowlist_rules: 0,
                    allowlist_packages: 0,
                    workspace_profiles: Vec::new(),
                }
            }
        },
        None => PolicyDoctorStatus {
            path: "<unavailable>".to_string(),
            state: "unavailable".to_string(),
            valid: true,
            error: None,
            mode: "enforce".to_string(),
            fail_open: false,
            min_block_severity: "high".to_string(),
            allowlist_paths: 0,
            allowlist_domains: 0,
            allowlist_rules: 0,
            allowlist_packages: 0,
            workspace_profiles: Vec::new(),
        },
    };

    // 3. SHA-256 tamper-evident audit chain verification.
    let audit_path = audit_override.or_else(PolicyConfig::default_audit_path);
    let audit_status = match audit_path.as_deref() {
        Some(path) => match verify_audit_chain(path) {
            Ok(res) => {
                if !res.valid {
                    healthy = false;
                }
                AuditDoctorStatus {
                    path: path.display().to_string(),
                    valid: res.valid,
                    total_records: res.total_records,
                    broken_at_seq: res.broken_at_seq,
                    detail: res.detail,
                }
            }
            Err(err) => {
                healthy = false;
                AuditDoctorStatus {
                    path: path.display().to_string(),
                    valid: false,
                    total_records: 0,
                    broken_at_seq: None,
                    detail: err,
                }
            }
        },
        None => AuditDoctorStatus {
            path: "<unavailable>".to_string(),
            valid: true,
            total_records: 0,
            broken_at_seq: None,
            detail: "audit path unavailable".to_string(),
        },
    };

    // 4. Optional loopback ONNX semantic sidecar connectivity check.
    let sidecar = probe_sidecar(&loaded_policy.semantic);
    if loaded_policy.semantic.enabled && !sidecar.loopback_valid {
        healthy = false;
    }

    // 5. In-process deterministic engine & cold-start CLI latency benchmark.
    let sample_event = HookEvent {
        agent: SourceAgent::ClaudeCode,
        phase: Phase::PreTool,
        tool_name: "Bash".to_string(),
        command: Some("git status && cargo test && curl http://localhost:8080/health".to_string()),
        target_paths: vec!["src/main.rs".to_string()],
        content: Some("# Normal docs\n团队协作：👨‍👩‍👧‍👦 OK\n".to_string()),
        ..Default::default()
    };
    let bench_policy = PolicyConfig::default();
    let opts = InspectOptions::from_policy(&sample_event, &bench_policy, true);
    let _ = inspect_event_with_policy(&sample_event, &opts, &bench_policy);
    let iters = 100u32;
    let started = Instant::now();
    for _ in 0..iters {
        let _ = inspect_event_with_policy(&sample_event, &opts, &bench_policy);
    }
    let avg_us = started.elapsed().as_micros() as f64 / f64::from(iters);
    let cli_pipe_min_ms = measure_guard_subprocess_ms();

    let report = DoctorReport {
        version: VERSION.to_string(),
        healthy,
        agents,
        policy: policy_status,
        audit: audit_status,
        sidecar,
        benchmark: BenchmarkDoctorStatus {
            iterations: iters,
            local_engine_avg_us: avg_us,
            cli_pipe_min_ms,
        },
    };

    if json_output {
        if let Ok(serialized) = serde_json::to_string_pretty(&report) {
            println!("{serialized}");
        }
    } else {
        print!("{}", render_doctor_report(&report, color_enabled()));
    }

    if healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn select_target_adapters(
    agent_arg: Option<&str>,
    home: &Path,
    cwd: &Path,
    auto_detect_only: bool,
) -> Vec<Box<dyn AgentAdapter>> {
    if let Some(raw) = agent_arg {
        if raw.eq_ignore_ascii_case("all") {
            return all_adapters();
        }
        let parsed = SourceAgent::from_cli(raw);
        if let Some(adp) = adapter_for(parsed) {
            return vec![adp];
        }
        eprintln!("[hookwall] unknown agent `{raw}` (supported: claude, opencode, cursor, openclaw, codex, hermes, all)");
        return Vec::new();
    }

    all_adapters()
        .into_iter()
        .filter(|adp| !auto_detect_only || adp.detect_installed(home, cwd))
        .collect()
}

fn resolve_hookwall_bin() -> String {
    env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(String::from))
        .unwrap_or_else(|| "hookwall".to_string())
}

fn measure_guard_subprocess_ms() -> Option<f64> {
    let exe = env::current_exe().ok()?;
    let payload = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}"#;
    let mut best_ms: Option<f64> = None;

    for _ in 0..3 {
        let started = Instant::now();
        let mut child = Command::new(&exe)
            .args(["guard", "--agent", "claude", "--offline", "--no-audit"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload);
        }
        let _ = child.wait().ok()?;
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        best_ms = Some(best_ms.map_or(ms, |cur| cur.min(ms)));
    }
    best_ms
}

fn run_allow(args: &[String]) -> ExitCode {
    if args.is_empty() {
        print_allow_usage();
        return ExitCode::FAILURE;
    }

    let mut mutation = AllowMutation::Add;
    let mut list_only = false;
    let mut config_override: Option<PathBuf> = None;
    let mut entries: Vec<(AllowKind, String)> = Vec::new();

    let mut i = 0;
    if matches!(args[0].as_str(), "remove" | "rm" | "del" | "delete") {
        mutation = AllowMutation::Remove;
        i = 1;
    } else if matches!(args[0].as_str(), "list" | "ls") {
        list_only = true;
        i = 1;
    }

    while i < args.len() {
        match args[i].as_str() {
            "--path" | "-p" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --path requires a value");
                    return ExitCode::FAILURE;
                };
                entries.push((AllowKind::Path, val.clone()));
                i += 2;
            }
            "--domain" | "-d" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --domain requires a value");
                    return ExitCode::FAILURE;
                };
                entries.push((AllowKind::Domain, val.clone()));
                i += 2;
            }
            "--rule" | "-r" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --rule requires a value");
                    return ExitCode::FAILURE;
                };
                entries.push((AllowKind::Rule, val.clone()));
                i += 2;
            }
            "--package" | "--pkg" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --package requires a value");
                    return ExitCode::FAILURE;
                };
                entries.push((AllowKind::Package, val.clone()));
                i += 2;
            }
            "--config" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --config requires a path");
                    return ExitCode::FAILURE;
                };
                config_override = Some(PathBuf::from(val));
                i += 2;
            }
            "--list" => {
                list_only = true;
                i += 1;
            }
            "-h" | "--help" => {
                print_allow_usage();
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {
                eprintln!("[hookwall] unknown allow flag: {other}");
                return ExitCode::FAILURE;
            }
            positional => {
                if looks_like_rule_id(positional) {
                    entries.push((AllowKind::Rule, positional.to_string()));
                    i += 1;
                } else {
                    eprintln!(
                        "[hookwall] ambiguous argument `{positional}` — specify --path, --domain, --rule, or --package"
                    );
                    return ExitCode::FAILURE;
                }
            }
        }
    }

    let Some(cfg_path) = config_override.or_else(PolicyConfig::default_config_path) else {
        eprintln!("[hookwall] unable to determine policy config path");
        return ExitCode::FAILURE;
    };

    if list_only {
        match PolicyConfig::load_from_path(&cfg_path) {
            Ok(policy) => {
                let state = if cfg_path.exists() {
                    "loaded"
                } else {
                    "default (not created yet)"
                };
                println!("Policy   : {} ({state})", cfg_path.display());
                println!("paths    : {:?}", policy.allowlist.paths);
                println!("domains  : {:?}", policy.allowlist.domains);
                println!("rules    : {:?}", policy.allowlist.rules);
                println!("packages : {:?}", policy.allowlist.packages);
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("[hookwall] {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    if entries.is_empty() {
        print_allow_usage();
        return ExitCode::FAILURE;
    }

    let mut had_error = false;
    for (kind, value) in entries {
        match update_allowlist(&cfg_path, kind, &value, mutation) {
            Ok(outcome) => {
                let bak_note = outcome
                    .backup_path
                    .as_ref()
                    .map(|b| format!(" [backup: {}]", b.display()))
                    .unwrap_or_default();
                match (mutation, outcome.changed) {
                    (AllowMutation::Add, true) => println!(
                        "[hookwall] [ADDED  ] {} `{}` -> {}{bak_note}",
                        kind.as_str(),
                        outcome.normalized_value,
                        outcome.config_path.display()
                    ),
                    (AllowMutation::Add, false) => println!(
                        "[hookwall] [EXISTS ] {} `{}` is already allowlisted in {}",
                        kind.as_str(),
                        outcome.normalized_value,
                        outcome.config_path.display()
                    ),
                    (AllowMutation::Remove, true) => println!(
                        "[hookwall] [REMOVED] {} `{}` from {}{bak_note}",
                        kind.as_str(),
                        outcome.normalized_value,
                        outcome.config_path.display()
                    ),
                    (AllowMutation::Remove, false) => println!(
                        "[hookwall] [MISSING] {} `{}` not found in {}",
                        kind.as_str(),
                        outcome.normalized_value,
                        outcome.config_path.display()
                    ),
                }
            }
            Err(err) => {
                had_error = true;
                eprintln!("[hookwall] [ERROR  ] {err}");
            }
        }
    }

    if had_error {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn print_allow_usage() {
    print!(
        "Usage:\n  \
           hookwall allow --path <glob> | --domain <host> | --rule <RULE_ID> | --package <name> [--config <path>]\n  \
           hookwall allow <RULE_ID> [--config <path>]\n  \
           hookwall allow list [--config <path>]\n  \
           hookwall allow remove --path <glob> | --domain <host> | --rule <RULE_ID> | --package <name> [--config <path>]\n\n\
         Updates ~/.hookwall/config.toml [allowlist] losslessly with an automatic .bak backup.\n"
    );
}

fn run_audit(args: &[String]) -> ExitCode {
    let mut limit: usize = 20;
    let mut decision_filter: Option<Decision> = None;
    let mut agent_filter: Option<SourceAgent> = None;
    let mut rule_filter: Option<String> = None;
    let mut verify_only = false;
    let mut json_output = false;
    let mut audit_override: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--limit" | "-n" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --limit requires a positive integer");
                    return ExitCode::FAILURE;
                };
                match val.parse::<usize>() {
                    Ok(n) if n > 0 => limit = n,
                    _ => {
                        eprintln!("[hookwall] invalid --limit value: {val}");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--decision" | "-d" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --decision requires allow|warn|block");
                    return ExitCode::FAILURE;
                };
                decision_filter = match val.to_ascii_lowercase().as_str() {
                    "allow" => Some(Decision::Allow),
                    "warn" => Some(Decision::Warn),
                    "block" => Some(Decision::Block),
                    _ => {
                        eprintln!("[hookwall] invalid --decision `{val}` (expected allow, warn, or block)");
                        return ExitCode::FAILURE;
                    }
                };
                i += 2;
            }
            "--agent" | "-a" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --agent requires a value");
                    return ExitCode::FAILURE;
                };
                agent_filter = Some(SourceAgent::from_cli(val));
                i += 2;
            }
            "--rule" | "-r" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --rule requires a rule ID");
                    return ExitCode::FAILURE;
                };
                rule_filter = Some(val.to_ascii_uppercase());
                i += 2;
            }
            "--audit-log" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --audit-log requires a path");
                    return ExitCode::FAILURE;
                };
                audit_override = Some(PathBuf::from(val));
                i += 2;
            }
            "--verify" => {
                verify_only = true;
                i += 1;
            }
            "--json" => {
                json_output = true;
                i += 1;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: hookwall audit [--limit <N>] [--decision <block|warn|allow>] [--agent <name>] [--rule <RULE_ID>] [--verify] [--json] [--audit-log <path>]\n\
                     Inspects recent SHA-256 hash-chained audit events and verifies chain tamper integrity."
                );
                return ExitCode::SUCCESS;
            }
            unknown => {
                eprintln!("[hookwall] unknown audit flag: {unknown}");
                return ExitCode::FAILURE;
            }
        }
    }

    let Some(audit_path) = audit_override.or_else(PolicyConfig::default_audit_path) else {
        eprintln!("[hookwall] unable to determine audit log path");
        return ExitCode::FAILURE;
    };

    let verify = match verify_audit_chain(&audit_path) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("[hookwall] {err}");
            return ExitCode::FAILURE;
        }
    };

    if verify_only {
        if json_output {
            let out = serde_json::json!({
                "path": audit_path.display().to_string(),
                "valid": verify.valid,
                "total_records": verify.total_records,
                "broken_at_seq": verify.broken_at_seq,
                "detail": verify.detail,
            });
            if let Ok(s) = serde_json::to_string_pretty(&out) {
                println!("{s}");
            }
        } else {
            println!(
                "[hookwall] Audit Chain ({}): {} — {}",
                audit_path.display(),
                if verify.valid { "OK" } else { "TAMPERED" },
                verify.detail
            );
        }
        return if verify.valid {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(2)
        };
    }

    let all_records = match read_audit_records(&audit_path) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("[hookwall] {err}");
            return ExitCode::from(2);
        }
    };

    let filtered: Vec<_> = all_records
        .into_iter()
        .filter(|rec| decision_filter.is_none_or(|d| rec.decision == d))
        .filter(|rec| agent_filter.is_none_or(|a| rec.agent == a))
        .filter(|rec| {
            rule_filter
                .as_deref()
                .is_none_or(|rf| rec.rule_ids.iter().any(|id| id.eq_ignore_ascii_case(rf)))
        })
        .collect();

    let start = filtered.len().saturating_sub(limit);
    let shown = &filtered[start..];

    if json_output {
        let out = serde_json::json!({
            "path": audit_path.display().to_string(),
            "chain_valid": verify.valid,
            "chain_detail": verify.detail,
            "total_matched": filtered.len(),
            "records": shown,
        });
        if let Ok(s) = serde_json::to_string_pretty(&out) {
            println!("{s}");
        }
    } else {
        println!(
            "Audit Log : {} ({} — {})",
            audit_path.display(),
            if verify.valid { "OK" } else { "TAMPERED" },
            verify.detail
        );
        if shown.is_empty() {
            println!("No matching audit records.");
        } else {
            println!(
                "Showing latest {} of {} matching record(s):",
                shown.len(),
                filtered.len()
            );
            println!(
                "--------------------------------------------------------------------------------"
            );
            for rec in shown {
                let dec = match rec.decision {
                    Decision::Block => "BLOCK",
                    Decision::Warn => "WARN ",
                    Decision::Allow => "ALLOW",
                };
                let rules = if rec.rule_ids.is_empty() {
                    "-".to_string()
                } else {
                    rec.rule_ids.join(",")
                };
                println!(
                    "#{:<4} {} | {dec} | {:<11} | {:>6.2}ms | {:<24} | {}",
                    rec.seq,
                    format_unix_utc(rec.timestamp_unix),
                    rec.agent.as_str(),
                    rec.elapsed_us as f64 / 1000.0,
                    rules,
                    rec.target_summary
                );
            }
        }
    }

    if verify.valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn run_mcp_proxy(args: &[String]) -> ExitCode {
    let mut server_id: Option<String> = None;
    let mut strict = false;
    let mut enable_pins = true;
    let mut reset_pins = false;
    let mut offline = false;
    let mut no_audit = false;
    let mut config_path: Option<PathBuf> = None;
    let mut audit_path: Option<PathBuf> = None;
    let mut pin_store_path: Option<PathBuf> = None;

    let mut i = 0;
    let mut child_start: Option<usize> = None;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                child_start = Some(i + 1);
                break;
            }
            "--name" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --name requires a server identifier");
                    return ExitCode::FAILURE;
                };
                server_id = Some(val.clone());
                i += 2;
            }
            "--strict" => {
                strict = true;
                i += 1;
            }
            "--no-pin" => {
                enable_pins = false;
                i += 1;
            }
            "--reset-pins" => {
                reset_pins = true;
                i += 1;
            }
            "--offline" => {
                offline = true;
                i += 1;
            }
            "--no-audit" => {
                no_audit = true;
                i += 1;
            }
            "--config" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --config requires a path");
                    return ExitCode::FAILURE;
                };
                config_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--audit-log" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --audit-log requires a path");
                    return ExitCode::FAILURE;
                };
                audit_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--pin-store" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("[hookwall] --pin-store requires a path");
                    return ExitCode::FAILURE;
                };
                pin_store_path = Some(PathBuf::from(val));
                i += 2;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: hookwall mcp-proxy [--name <id>] [--strict] [--no-pin] [--reset-pins] [--offline] [--config <path>] -- <server-cmd> [args...]\n\
                     Transparently proxies a stdio MCP server over JSON-RPC 2.0, blocking MCP Tool Poisoning, Rug Pull schema mutations, unsafe tool calls, and hidden Unicode responses."
                );
                return ExitCode::SUCCESS;
            }
            flag if flag.starts_with('-') => {
                eprintln!(
                    "[hookwall] unknown mcp-proxy flag: {flag} (place server command after `--`)"
                );
                return ExitCode::FAILURE;
            }
            _ => {
                child_start = Some(i);
                break;
            }
        }
    }

    let Some(start) = child_start else {
        eprintln!("[hookwall] mcp-proxy requires a server command, e.g. `hookwall mcp-proxy -- npx -y @modelcontextprotocol/server-filesystem .`");
        return ExitCode::FAILURE;
    };
    let Some((server_cmd, server_args)) = args[start..].split_first() else {
        eprintln!("[hookwall] missing server command after `--`");
        return ExitCode::FAILURE;
    };

    let policy = match config_path.as_deref() {
        Some(path) => PolicyConfig::load_from_path(path),
        None => PolicyConfig::load_default(),
    }
    .unwrap_or_default();

    let resolved_id = server_id.unwrap_or_else(|| {
        let mut parts = vec![server_cmd.clone()];
        parts.extend(server_args.iter().take(2).cloned());
        parts.join(" ")
    });

    let cfg = McpProxyConfig {
        server_id: resolved_id,
        strict,
        enable_pins,
        reset_pins,
        offline,
        pin_store_path: if enable_pins {
            pin_store_path.or_else(McpProxyConfig::default_pin_store_path)
        } else {
            None
        },
        audit_path: if no_audit {
            None
        } else {
            audit_path.or_else(PolicyConfig::default_audit_path)
        },
        policy,
    };

    match run_stdio_proxy(server_cmd, server_args, cfg) {
        Ok(code) => ExitCode::from((code & 0xFF) as u8),
        Err(err) => {
            eprintln!("[hookwall] {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    print!(
        "hookwall — Real-time <5ms Rust security firewall for AI coding agents\n\n\
         Usage:\n  \
           hookwall <command> [flags]\n\n\
         Commands:\n  \
           init       Detect installed coding agents and attach lifecycle hooks (auto .bak backup)\n  \
           uninstall  Remove hookwall hooks while preserving existing user hooks\n  \
           allow      Manage ~/.hookwall/config.toml allowlist (paths, domains, rules, packages)\n  \
           audit      Inspect recent SHA-256 hash-chained audit logs and verify chain integrity\n  \
           mcp-proxy  Transparent stdio MCP firewall proxy (Tool Poisoning & Rug Pull guard)\n  \
           guard      Evaluate a hook JSON event from stdin (exit 0 allow / exit 2 block)\n  \
           scan       Scan a directory or file for hidden Unicode payloads and unsafe configs\n  \
           doctor     Health check hooks (incl. Windsurf/Cline/Gemini), policy, audit chain & sidecar (--json)\n  \
           version    Print hookwall version\n"
    );
}
