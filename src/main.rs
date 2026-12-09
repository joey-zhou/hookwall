#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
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
        "init" => {
            println!("[hookwall] Auto-discovery & multi-agent hook wiring coming in M2.");
            ExitCode::SUCCESS
        }
        "guard" => {
            println!("[hookwall] Real-time <5ms hook inspection engine coming in M1.");
            ExitCode::SUCCESS
        }
        "scan" => {
            println!("[hookwall] Static repository Unicode/ChainDrop scanner coming in M1.");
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

fn print_usage() {
    print!(
        "hookwall — Real-time <5ms Rust security firewall for AI coding agents\n\n\
         Usage:\n  \
           hookwall <command> [flags]\n\n\
         Commands:\n  \
           init       Detect installed coding agents and attach lifecycle hooks\n  \
           guard      Evaluate a normalized or native agent hook event from stdin\n  \
           scan       Scan a directory or file for hidden Unicode payloads and unsafe configs\n  \
           doctor     Verify hook installations, config validity, and hot-path latency\n  \
           version    Print hookwall version\n"
    );
}
