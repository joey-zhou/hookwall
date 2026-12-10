#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;

use hookwall::event::{Decision, Finding, HookEvent, SourceAgent};
use hookwall::inspect::{inspect_event, InspectOptions};
use hookwall::scan::scan_path;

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
        "init" | "uninstall" => {
            println!(
                "[hookwall] Multi-agent auto-wiring & backup-safe init/uninstall coming in M2."
            );
            ExitCode::SUCCESS
        }
        "doctor" => {
            println!("[hookwall] Hook diagnostics & latency benchmark coming in M2.");
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("[hookwall] unknown command: {other}\n");
            print_usage();
            ExitCode::FAILURE
        }
    }
}

fn run_guard(args: &[String]) -> ExitCode {
    let mut agent_hint: Option<SourceAgent> = None;
    let mut offline = false;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" | "-a" => {
                if let Some(val) = args.get(i + 1) {
                    agent_hint = Some(SourceAgent::from_cli(val));
                    i += 2;
                    continue;
                }
                eprintln!("[hookwall] --agent requires a value");
                return ExitCode::FAILURE;
            }
            "--offline" => offline = true,
            "--json" => json_output = true,
            "-h" | "--help" => {
                println!(
                    "Usage: hookwall guard [--agent <claude|opencode|cursor|codex|hermes|openclaw>] [--offline] [--json]\n\
                     Reads a hook JSON payload from stdin, evaluates deterministic security rules, and exits 0 (allow) or 2 (block)."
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

    let mut stdin_buf = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut stdin_buf) {
        eprintln!("[hookwall] failed to read stdin: {err}");
        return ExitCode::FAILURE;
    }

    if stdin_buf.trim().is_empty() {
        return ExitCode::SUCCESS;
    }

    let event = match HookEvent::from_json_str(&stdin_buf, agent_hint) {
        Ok(ev) => ev,
        Err(err) => {
            eprintln!("[hookwall] {err}");
            return ExitCode::FAILURE;
        }
    };

    let opts = InspectOptions::for_event(&event, offline);
    let report = inspect_event(&event, &opts);

    if json_output {
        if let Ok(serialized) = serde_json::to_string_pretty(&report) {
            println!("{serialized}");
        }
    } else if !report.findings.is_empty() {
        render_guard_alert(report.decision, &report.findings, report.elapsed_us);
    }

    ExitCode::from(report.decision.exit_code())
}

fn run_scan(args: &[String]) -> ExitCode {
    let mut target: Option<&str> = None;
    let mut json_output = false;

    for arg in args {
        match arg.as_str() {
            "--json" => json_output = true,
            "-h" | "--help" => {
                println!(
                    "Usage: hookwall scan <path> [--json]\n\
                     Recursively scans a file or repository for hidden Unicode payloads and unsafe agent/Git configs."
                );
                return ExitCode::SUCCESS;
            }
            flag if flag.starts_with('-') => {
                eprintln!("[hookwall] unknown scan flag: {flag}");
                return ExitCode::FAILURE;
            }
            path => target = Some(path),
        }
    }

    let target_path = Path::new(target.unwrap_or("."));
    let report = match scan_path(target_path) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("[hookwall] {err}");
            return ExitCode::FAILURE;
        }
    };

    if json_output {
        if let Ok(serialized) = serde_json::to_string_pretty(&report) {
            println!("{serialized}");
        }
    } else if report.findings.is_empty() {
        println!(
            "[hookwall] CLEAN: scanned {} text file(s) in {:.2}ms — 0 threats detected.",
            report.files_scanned,
            report.elapsed_us as f64 / 1000.0
        );
    } else {
        let use_color = use_ansi_color();
        let (red, bold, reset) = color_codes(use_color);
        eprintln!(
            "{red}{bold}========================================================================{reset}"
        );
        eprintln!(
            "{red}{bold}[HOOKWALL SCAN] {} threat(s) found across {} file(s) ({:.2}ms){reset}",
            report.findings.len(),
            report.files_scanned,
            report.elapsed_us as f64 / 1000.0
        );
        eprintln!(
            "{red}{bold}========================================================================{reset}"
        );
        for item in &report.findings {
            eprintln!(
                "  File    : {}\n  Rule    : {} ({})\n  Summary : {}",
                item.path,
                item.finding.rule_id,
                item.finding.severity.as_str(),
                item.finding.summary
            );
            if let Some(ref decoded) = item.finding.decoded_payload {
                eprintln!("  Decoded : {decoded}");
            }
            if let Some(ref fix) = item.finding.remediation {
                eprintln!("  Action  : {fix}");
            }
            eprintln!("------------------------------------------------------------------------");
        }
    }

    if report.findings.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn render_guard_alert(decision: Decision, findings: &[Finding], elapsed_us: u64) {
    let use_color = use_ansi_color();
    let (red, bold, reset) = color_codes(use_color);
    let badge = match decision {
        Decision::Block => "HOOKWALL BLOCKED",
        Decision::Warn => "HOOKWALL WARNING",
        Decision::Allow => "HOOKWALL NOTICE",
    };

    eprintln!(
        "{red}{bold}+----------------------------------------------------------------------+{reset}"
    );
    eprintln!(
        "{red}{bold}| [{badge}] {} finding(s) | latency: {:.2}ms{reset}",
        findings.len(),
        elapsed_us as f64 / 1000.0
    );
    eprintln!(
        "{red}{bold}+----------------------------------------------------------------------+{reset}"
    );
    for finding in findings {
        eprintln!(
            "  Rule    : {} ({})",
            finding.rule_id,
            finding.severity.as_str()
        );
        eprintln!("  Reason  : {}", finding.summary);
        if let Some(ref decoded) = finding.decoded_payload {
            eprintln!("  Decoded : {decoded}");
        }
        if let Some(ref evidence) = finding.evidence {
            eprintln!("  Target  : {evidence}");
        }
        if let Some(ref fix) = finding.remediation {
            eprintln!("  Hint    : {fix}");
        }
        eprintln!("------------------------------------------------------------------------");
    }
}

fn use_ansi_color() -> bool {
    env::var_os("NO_COLOR").is_none()
}

fn color_codes(enabled: bool) -> (&'static str, &'static str, &'static str) {
    if enabled {
        ("\x1b[31m", "\x1b[1m", "\x1b[0m")
    } else {
        ("", "", "")
    }
}

fn print_usage() {
    print!(
        "hookwall — Real-time <5ms Rust security firewall for AI coding agents\n\n\
         Usage:\n  \
           hookwall <command> [flags]\n\n\
         Commands:\n  \
           guard      Evaluate a hook JSON event from stdin (exit 0 allow / exit 2 block)\n  \
           scan       Scan a directory or file for hidden Unicode payloads and unsafe configs\n  \
           init       Detect installed coding agents and attach lifecycle hooks (M2)\n  \
           doctor     Verify hook installations, config validity, and hot-path latency (M2)\n  \
           version    Print hookwall version\n"
    );
}
