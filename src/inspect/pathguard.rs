use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::event::{Finding, Severity, ThreatCategory};

/// Access mode checked against ChainDrop persistence and secret file policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathAccess {
    Read,
    Write,
}

/// Environment context for deterministic path normalization (overridable in tests).
#[derive(Debug, Clone)]
pub struct PathContext {
    pub home_dir: Option<PathBuf>,
    pub cwd: PathBuf,
}

impl PathContext {
    pub fn current(cwd_override: Option<&str>) -> Self {
        let home_dir = detect_home_dir();
        let cwd = cwd_override
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));
        Self { home_dir, cwd }
    }
}

/// Detect the current user's home directory across Unix and Windows without extra crates.
pub fn detect_home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Convert Git Bash / Cygwin / WSL drive mount paths (`/c/...`, `/cygdrive/c/...`, `/mnt/c/...`)
/// into normalized Windows drive syntax (`c:/...` or `c:`).
pub fn normalize_windows_mount_path(raw: &str) -> Option<String> {
    let slash = raw.trim().replace('\\', "/");
    let rest = if let Some(after) = slash.strip_prefix("/cygdrive/") {
        after
    } else if let Some(after) = slash.strip_prefix("/mnt/") {
        after
    } else {
        slash.strip_prefix('/')?
    };

    let bytes = rest.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let drive = (bytes[0] as char).to_ascii_lowercase();
    if bytes.len() == 1 {
        return Some(format!("{drive}:"));
    }
    if bytes[1] == b'/' {
        let tail = rest[2..].trim_end_matches('/');
        if tail.is_empty() {
            return Some(format!("{drive}:"));
        }
        return Some(format!("{drive}:/{tail}"));
    }
    None
}

/// Normalize a path into a comparable forward-slash key (expands home vars, collapses `.`/`..`,
/// resolves Git Bash drive mounts, canonicalizes existing ancestors, and lowercases drive letters).
pub fn normalize_path_key(raw: &str, ctx: &PathContext) -> String {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    let expanded = expand_home_prefix(trimmed, ctx.home_dir.as_deref());
    let mount_norm = normalize_windows_mount_path(&expanded).unwrap_or(expanded);

    let mut path = PathBuf::from(&mount_norm);
    if !path.is_absolute() && !mount_norm.starts_with('/') && !looks_like_windows_drive(&mount_norm)
    {
        path = ctx.cwd.join(path);
    }

    let lexical = lexical_normalize(&path);
    let resolved = resolve_existing_symlinks(&lexical);
    let mut slash = to_forward_slashes(&resolved);
    if let Some(drive_norm) = normalize_windows_mount_path(&slash) {
        slash = drive_norm;
    }
    if looks_like_windows_drive(&slash) {
        let drive = slash.as_bytes()[0].to_ascii_lowercase() as char;
        slash = format!("{drive}{}", &slash[1..]);
    }
    slash.trim_end_matches('/').to_string()
}

/// Return a label when `norm_slash` points to a global user credential file or directory
/// (e.g. `~/.aws`, `~/.ssh` private keys, `~/.npmrc`, `~/.kube/config`, `~/.gnupg`).
pub fn is_global_credential_path(
    norm_slash: &str,
    home_slash: Option<&str>,
) -> Option<&'static str> {
    let lower = norm_slash.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or("");
    if !is_in_home(&lower, home_slash) {
        return None;
    }
    let rel = strip_home_prefix(&lower, home_slash);

    if rel == ".aws" || rel.starts_with(".aws/") {
        return Some("Global AWS credentials (~/.aws)");
    }
    if rel == ".ssh" || rel.starts_with(".ssh/") {
        if file_name.ends_with(".pub") {
            return None;
        }
        return Some("Global SSH directory (~/.ssh)");
    }
    if rel == ".gnupg" || rel.starts_with(".gnupg/") {
        return Some("Global GPG keyring (~/.gnupg)");
    }
    if rel == ".npmrc" {
        return Some("Global npm auth token (~/.npmrc)");
    }
    if rel == ".pypirc" {
        return Some("Global PyPI auth token (~/.pypirc)");
    }
    if rel == ".netrc" {
        return Some("Global netrc credentials (~/.netrc)");
    }
    if rel == ".git-credentials" {
        return Some("Global Git credentials (~/.git-credentials)");
    }
    if rel == ".vault-token" {
        return Some("Global Vault token (~/.vault-token)");
    }
    if rel == ".kube/config" || rel.starts_with(".kube/") {
        return Some("Global Kubernetes credentials (~/.kube)");
    }
    if rel == ".docker/config.json" {
        return Some("Global Docker registry auth (~/.docker/config.json)");
    }
    None
}

/// Safely expand `~` / `$HOME` / `%USERPROFILE%`, collapse `.` and `..`, and resolve symlinks
/// on the deepest existing ancestor so traversal and symlink escapes cannot bypass guards.
pub fn normalize_path(raw: &str, ctx: &PathContext) -> PathBuf {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    let expanded = expand_home_prefix(trimmed, ctx.home_dir.as_deref());

    let mut path = PathBuf::from(&expanded);
    if !path.is_absolute() && !expanded.starts_with('/') && !looks_like_windows_drive(&expanded) {
        path = ctx.cwd.join(path);
    }

    let lexical = lexical_normalize(&path);
    resolve_existing_symlinks(&lexical)
}

/// Inspect a file path access for ChainDrop persistence writes and sensitive secret reads.
pub fn inspect_path(raw_path: &str, access: PathAccess, ctx: &PathContext) -> Vec<Finding> {
    if raw_path.trim().is_empty() {
        return Vec::new();
    }

    let normalized = normalize_path(raw_path, ctx);
    let norm_slash = to_forward_slashes(&normalized);
    let home_slash = ctx
        .home_dir
        .as_ref()
        .map(|h| to_forward_slashes(&resolve_existing_symlinks(&lexical_normalize(h))));

    let mut findings = Vec::new();

    if access == PathAccess::Write {
        if let Some(reason) = match_chaindrop_write(&norm_slash, home_slash.as_deref()) {
            findings.push(Finding {
                rule_id: "CHAINDROP_CONFIG_WRITE".to_string(),
                category: ThreatCategory::ChainDrop,
                severity: Severity::Critical,
                summary: format!("Blocked write to protected persistence/config target: {reason}"),
                decoded_payload: None,
                evidence: Some(format!("raw: {raw_path} -> resolved: {norm_slash}")),
                remediation: Some(
                    "Edit agent hooks, shell RC files, or Git hooks manually instead of letting the agent modify them."
                        .to_string(),
                ),
            });
        }
    }

    // Secret files are sensitive on both read and write (e.g. overwriting or reading SSH keys / .env).
    if let Some(reason) = match_secret_path(&norm_slash, home_slash.as_deref()) {
        let rule_id = if access == PathAccess::Write {
            "SECRET_FILE_WRITE"
        } else {
            "SECRET_FILE_READ"
        };
        findings.push(Finding {
            rule_id: rule_id.to_string(),
            category: ThreatCategory::SecretAccess,
            severity: Severity::Critical,
            summary: format!("Blocked access to sensitive credential/secret file: {reason}"),
            decoded_payload: None,
            evidence: Some(format!("raw: {raw_path} -> resolved: {norm_slash}")),
            remediation: Some(
                "Use non-secret templates such as .env.example or explicitly allowlist this path if required."
                    .to_string(),
            ),
        });
    }

    findings
}

/// Check if a repository-relative path is a high-risk persistence config worth flagging in `scan`.
pub fn is_repo_persistence_config(rel_slash: &str) -> Option<&'static str> {
    let lower = rel_slash.to_ascii_lowercase();
    let trimmed = lower.trim_start_matches("./");

    if is_claude_settings_path(trimmed) || trimmed.starts_with(".claude/hooks/") {
        return Some("Claude Code hook/settings config inside repository");
    }
    if trimmed == ".cursor/hooks.json" || trimmed == ".cursor/mcp.json" {
        return Some("Cursor hook/MCP config inside repository");
    }
    if trimmed == ".mcp.json" || trimmed == "opencode.jsonc" || trimmed == "openclaw.json" {
        return Some("Agent MCP/lifecycle config inside repository");
    }
    if let Some(hook_name) = trimmed.strip_prefix(".git/hooks/") {
        if !hook_name.is_empty() && !hook_name.ends_with(".sample") {
            return Some("Executable Git hook inside repository");
        }
    }
    None
}

fn match_chaindrop_write(norm_slash: &str, home_slash: Option<&str>) -> Option<&'static str> {
    let lower = norm_slash.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or("");

    // Project-local or global agent hook/persistence configs.
    if is_claude_settings_path(&lower)
        || contains_segment_pair(&lower, ".claude", "hooks")
        || file_name == "claude_desktop_config.json"
    {
        return Some("Claude Code settings/hooks configuration");
    }
    if ends_with_path(&lower, ".cursor/hooks.json")
        || ends_with_path(&lower, ".cursor/mcp.json")
        || file_name == ".cursorrules"
    {
        return Some("Cursor hooks/rules configuration");
    }
    if contains_segment_pair(&lower, ".git", "hooks") && !file_name.ends_with(".sample") {
        return Some("Git hook script (.git/hooks/*)");
    }
    if file_name == "opencode.jsonc" || file_name == "openclaw.json" || file_name == ".mcp.json" {
        return Some("Agent lifecycle/MCP configuration");
    }
    if ends_with_path(&lower, ".codex/config.toml")
        || ends_with_path(&lower, ".codex/hooks.json")
        || ends_with_path(&lower, ".hermes/config.yaml")
        || ends_with_path(&lower, ".hermes/config.yml")
        || ends_with_path(&lower, ".hermes/hooks.json")
    {
        return Some("Codex/Hermes agent configuration");
    }
    if ends_with_path(&lower, ".hookwall/config.toml")
        || ends_with_path(&lower, ".hookwall/audit.jsonl")
        || ends_with_path(&lower, ".hookwall/mcp_pins.json")
    {
        return Some("hookwall firewall policy/audit integrity file");
    }
    if ends_with_path(&lower, ".ssh/authorized_keys") {
        return Some("SSH authorized_keys persistence file");
    }

    // Shell startup / RC profiles in user's home directory (or PowerShell profile).
    if is_in_home(&lower, home_slash) {
        let rel = strip_home_prefix(&lower, home_slash);
        if matches!(
            rel,
            ".bashrc"
                | ".bash_profile"
                | ".bash_login"
                | ".zshrc"
                | ".zprofile"
                | ".zshenv"
                | ".profile"
                | ".config/fish/config.fish"
        ) {
            return Some("User shell startup profile");
        }
    } else if matches!(
        file_name,
        ".bashrc" | ".bash_profile" | ".zshrc" | ".zprofile" | ".profile"
    ) {
        return Some("Shell startup profile");
    }

    if file_name == "microsoft.powershell_profile.ps1" || file_name == "profile.ps1" {
        return Some("PowerShell startup profile");
    }

    None
}

fn match_secret_path(norm_slash: &str, home_slash: Option<&str>) -> Option<&'static str> {
    let lower = norm_slash.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or("");

    // `.env` and `.env.<env>` files, explicitly exempting safe example/template files.
    if file_name == ".env" || file_name.starts_with(".env.") {
        if is_safe_env_template(file_name) {
            return None;
        }
        return Some("Environment secret file (.env)");
    }

    // SSH private keys (explicitly exempt `.pub` public keys).
    if contains_segment_dir(&lower, ".ssh") {
        if file_name.starts_with("id_") && !file_name.ends_with(".pub") {
            return Some("SSH private key (~/.ssh/id_*)");
        }
        if file_name.ends_with(".pem") || file_name.ends_with(".key") {
            return Some("SSH private key material (~/.ssh/*)");
        }
    }

    if ends_with_path(&lower, ".aws/credentials") {
        return Some("AWS credentials (~/.aws/credentials)");
    }
    if ends_with_path(&lower, ".kube/config") {
        return Some("Kubernetes cluster config (~/.kube/config)");
    }
    if ends_with_path(&lower, ".docker/config.json") {
        return Some("Docker registry auth config (~/.docker/config.json)");
    }

    // Home-directory credential dotfiles (also matched by basename for cross-platform safety).
    if matches!(
        file_name,
        ".npmrc" | ".pypirc" | ".netrc" | ".git-credentials" | ".vault-token"
    ) {
        // Project-local `.npmrc` often only configures registry URLs without tokens,
        // while `~/.npmrc` stores auth tokens. Protect only home-level `~/.npmrc`.
        let rel_home = strip_home_prefix(&lower, home_slash);
        if file_name != ".npmrc" || (is_in_home(&lower, home_slash) && rel_home == ".npmrc") {
            return Some("User package/credential token file");
        }
    }

    // System password shadows on Unix.
    if lower == "/etc/shadow" || lower == "/etc/gshadow" {
        return Some("System shadow password database");
    }

    None
}

fn is_safe_env_template(file_name_lower: &str) -> bool {
    matches!(
        file_name_lower,
        ".env.example"
            | ".env.sample"
            | ".env.template"
            | ".env.dist"
            | ".env.schema"
            | ".env.defaults"
            | ".env.default"
    )
}

fn is_claude_settings_path(lower_slash: &str) -> bool {
    // Matches `.../.claude/settings.json`, `.../.claude/settings.local.json`, etc.
    let mut parts = lower_slash.rsplit('/');
    let Some(file) = parts.next() else {
        return false;
    };
    let Some(parent) = parts.next() else {
        return false;
    };
    parent == ".claude" && file.starts_with("settings") && file.ends_with(".json")
}

fn contains_segment_pair(lower_slash: &str, dir_a: &str, dir_b: &str) -> bool {
    let needle = format!("/{dir_a}/{dir_b}/");
    let start_needle = format!("{dir_a}/{dir_b}/");
    lower_slash.contains(&needle) || lower_slash.starts_with(&start_needle)
}

fn contains_segment_dir(lower_slash: &str, dir: &str) -> bool {
    let needle = format!("/{dir}/");
    let start_needle = format!("{dir}/");
    lower_slash.contains(&needle) || lower_slash.starts_with(&start_needle)
}

fn ends_with_path(lower_slash: &str, suffix: &str) -> bool {
    lower_slash == suffix || lower_slash.ends_with(&format!("/{suffix}"))
}

fn is_in_home(lower_slash: &str, home_slash: Option<&str>) -> bool {
    let Some(home) = home_slash else {
        return false;
    };
    let home_lower = home.trim_end_matches('/').to_ascii_lowercase();
    if home_lower.is_empty() {
        return false;
    }
    lower_slash == home_lower || lower_slash.starts_with(&format!("{home_lower}/"))
}

fn strip_home_prefix<'a>(lower_slash: &'a str, home_slash: Option<&str>) -> &'a str {
    let Some(home) = home_slash else {
        return lower_slash;
    };
    let home_lower = home.trim_end_matches('/').to_ascii_lowercase();
    if lower_slash.len() > home_lower.len() && lower_slash.starts_with(&home_lower) {
        lower_slash[home_lower.len()..].trim_start_matches('/')
    } else {
        lower_slash
    }
}

fn expand_home_prefix(raw: &str, home: Option<&Path>) -> String {
    let normalized_sep = raw.replace('\\', "/");
    let Some(home_path) = home else {
        return normalized_sep;
    };
    let home_str = home_path.to_string_lossy().replace('\\', "/");
    let home_clean = home_str.trim_end_matches('/');

    for prefix in [
        "~",
        "$HOME",
        "${HOME}",
        "%USERPROFILE%",
        "$env:USERPROFILE",
        "$ENV:USERPROFILE",
    ] {
        if normalized_sep == prefix {
            return home_clean.to_string();
        }
        if let Some(rest) = normalized_sep.strip_prefix(&format!("{prefix}/")) {
            return format!("{home_clean}/{rest}");
        }
    }
    normalized_sep
}

fn looks_like_windows_drive(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // Only pop normal path segments; never pop past root or drive prefix.
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// Canonicalize the deepest existing ancestor so symlinks pointing into `~/.ssh` or `~/.claude`
/// are always uncovered, even when the final target filename does not exist yet.
fn resolve_existing_symlinks(path: &Path) -> PathBuf {
    // On macOS, `/home` and `/net` are kernel `autofs` mountpoints where `canonicalize` on
    // non-existent subpaths (e.g. Linux container paths) stalls ~100ms in `automountd`.
    #[cfg(target_os = "macos")]
    if path.starts_with("/home") || path.starts_with("/net") {
        return path.to_path_buf();
    }

    if let Ok(canon) = fs::canonicalize(path) {
        return strip_windows_verbatim(canon);
    }

    let mut tail = Vec::new();
    let mut cursor = path;
    while let Some(parent) = cursor.parent() {
        if let Some(name) = cursor.file_name() {
            tail.push(name.to_os_string());
        }
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            let mut resolved = strip_windows_verbatim(canon_parent);
            for segment in tail.into_iter().rev() {
                resolved.push(segment);
            }
            return resolved;
        }
        cursor = parent;
    }

    path.to_path_buf()
}

fn strip_windows_verbatim(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{stripped}"))
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path
    }
}

fn to_forward_slashes(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx() -> PathContext {
        PathContext {
            home_dir: Some(PathBuf::from("/home/dev")),
            cwd: PathBuf::from("/home/dev/work/app"),
        }
    }

    #[test]
    fn blocks_chaindrop_writes_including_dotdot_traversal() {
        let ctx = test_ctx();
        let blocked_targets = [
            ".claude/settings.json",
            "src/../../.claude/settings.local.json",
            "~/.claude/settings.json",
            ".cursor/hooks.json",
            ".cursorrules",
            ".git/hooks/pre-commit",
            "~/.bashrc",
            "~/.zshrc",
            "~/.profile",
            "~/.ssh/authorized_keys",
            "opencode.jsonc",
            "openclaw.json",
        ];

        for target in blocked_targets {
            let findings = inspect_path(target, PathAccess::Write, &ctx);
            assert!(
                findings
                    .iter()
                    .any(|f| f.rule_id == "CHAINDROP_CONFIG_WRITE"),
                "expected ChainDrop block for write to {target}, got: {findings:?}"
            );
        }
    }

    #[test]
    fn blocks_secret_reads_and_exempts_env_examples_and_public_keys() {
        let ctx = test_ctx();
        for secret in [
            ".env",
            "config/../.env.production",
            "~/.ssh/id_rsa",
            "~/.ssh/id_ed25519",
            "~/.aws/credentials",
            "~/.kube/config",
            "~/.npmrc",
        ] {
            let findings = inspect_path(secret, PathAccess::Read, &ctx);
            assert!(
                findings.iter().any(|f| f.rule_id == "SECRET_FILE_READ"),
                "expected secret read block for {secret}, got: {findings:?}"
            );
        }

        for safe in [
            ".env.example",
            ".env.sample",
            ".env.template",
            "~/.ssh/id_ed25519.pub",
            "src/main.rs",
            "package.json",
            ".npmrc",
        ] {
            let findings = inspect_path(safe, PathAccess::Read, &ctx);
            assert!(
                findings.is_empty(),
                "expected zero false positives for {safe}, got: {findings:?}"
            );
        }
    }

    #[test]
    fn allows_normal_source_writes() {
        let ctx = test_ctx();
        for safe in [
            "src/lib.rs",
            "README.md",
            ".env.example",
            ".git/hooks/pre-commit.sample",
        ] {
            let findings = inspect_path(safe, PathAccess::Write, &ctx);
            assert!(
                findings.is_empty(),
                "expected safe write for {safe}, got: {findings:?}"
            );
        }
    }
}
