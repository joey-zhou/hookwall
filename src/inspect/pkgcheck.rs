use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::event::{Finding, Severity, ThreatCategory};
use crate::inspect::pathguard::detect_home_dir;
use crate::inspect::shell::{extract_command_and_args, parse_shell};

/// Newly published packages younger than 14 days are blocked as high Slopsquatting risk.
pub const NEW_PACKAGE_THRESHOLD_DAYS: u64 = 14;

/// Local metadata cache TTL (24 hours) so repeat installs never incur network latency.
pub const CACHE_TTL_SECS: u64 = 24 * 60 * 60;

/// Strict per-request timeout so slow/offline networks never stall an agent terminal.
pub const HTTP_TIMEOUT_MS: u64 = 800;

/// Cap registry JSON response read size to avoid downloading multi-MB packuments on the hot path.
const MAX_REGISTRY_RESPONSE_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Npm,
    PyPi,
    Crates,
}

impl Ecosystem {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::PyPi => "pypi",
            Self::Crates => "crates",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageSpec {
    pub ecosystem: Ecosystem,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageMetadata {
    pub exists: bool,
    pub created_at_unix: Option<u64>,
    pub downloads: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheEntry {
    checked_at_unix: u64,
    meta: PackageMetadata,
}

/// Configuration for package installation inspection.
#[derive(Debug, Clone)]
pub struct PkgCheckConfig {
    pub enable_network: bool,
    pub cache_path: Option<PathBuf>,
    pub timeout_ms: u64,
    pub min_age_days: u64,
}

impl Default for PkgCheckConfig {
    fn default() -> Self {
        let cache_path = detect_home_dir().map(|h| h.join(".hookwall").join("pkg_cache.json"));
        Self {
            enable_network: true,
            cache_path,
            timeout_ms: HTTP_TIMEOUT_MS,
            min_age_days: NEW_PACKAGE_THRESHOLD_DAYS,
        }
    }
}

/// Abstraction over registry metadata fetches so tests stay offline and deterministic.
pub trait RegistryFetcher {
    fn fetch(
        &self,
        ecosystem: Ecosystem,
        package: &str,
        timeout_ms: u64,
    ) -> Option<PackageMetadata>;
}

/// Production registry fetcher using lightweight sync `ureq` + `rustls` (zero tokio/openssl).
pub struct LiveRegistryFetcher;

impl RegistryFetcher for LiveRegistryFetcher {
    fn fetch(
        &self,
        ecosystem: Ecosystem,
        package: &str,
        timeout_ms: u64,
    ) -> Option<PackageMetadata> {
        crate::ensure_tls_provider();
        let timeout = Duration::from_millis(timeout_ms.min(HTTP_TIMEOUT_MS));
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .build();
        let agent = ureq::Agent::new_with_config(config);

        match ecosystem {
            Ecosystem::Npm => fetch_npm(&agent, package),
            Ecosystem::PyPi => fetch_pypi(&agent, package),
            Ecosystem::Crates => fetch_crates(&agent, package),
        }
    }
}

/// Inspect a shell command for package installation Slopsquatting, typosquatting, or ultra-new packages.
pub fn inspect_package_command(command: &str, config: &PkgCheckConfig) -> Vec<Finding> {
    inspect_package_command_with(command, config, &LiveRegistryFetcher, current_unix_secs())
}

/// Deterministic entry point allowing injected clock and registry fetcher for tests.
pub fn inspect_package_command_with<F: RegistryFetcher>(
    command: &str,
    config: &PkgCheckConfig,
    fetcher: &F,
    now_unix: u64,
) -> Vec<Finding> {
    let specs = extract_package_installs(command);
    if specs.is_empty() {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let mut cache = config
        .cache_path
        .as_deref()
        .map(load_cache)
        .unwrap_or_default();
    let mut cache_dirty = false;

    for spec in specs {
        let normalized_name = normalize_pkg_name(spec.ecosystem, &spec.name);

        // Built-in popular packages pass instantly with zero network latency.
        if is_known_popular(spec.ecosystem, &normalized_name) {
            continue;
        }

        // 1. Offline Damerau-Levenshtein distance-1 typosquatting / slopsquatting check.
        if let Some(target) = find_typosquat_match(spec.ecosystem, &normalized_name) {
            findings.push(Finding {
                rule_id: "PKG_TYPOSQUAT".to_string(),
                category: ThreatCategory::PackageSupplyChain,
                severity: Severity::Critical,
                summary: format!(
                    "Suspected Slopsquatting/typosquat package `{}` ({}) is edit-distance 1 from popular package `{target}`",
                    spec.name,
                    spec.ecosystem.as_str()
                ),
                decoded_payload: Some(format!("{} -> did you mean `{target}`?", spec.name)),
                evidence: Some(command.trim().to_string()),
                remediation: Some(format!(
                    "Verify the exact package spelling (`{target}`) before installing."
                )),
            });
            continue;
        }

        if !config.enable_network {
            continue;
        }

        // 2. On-demand registry metadata check with 24h local TTL cache.
        let cache_key = format!("{}:{normalized_name}", spec.ecosystem.as_str());
        let meta = if let Some(entry) = cache
            .get(&cache_key)
            .filter(|e| now_unix.saturating_sub(e.checked_at_unix) < CACHE_TTL_SECS)
        {
            Some(entry.meta.clone())
        } else {
            let fetched = fetcher.fetch(spec.ecosystem, &spec.name, config.timeout_ms);
            if let Some(ref fresh) = fetched {
                cache.insert(
                    cache_key,
                    CacheEntry {
                        checked_at_unix: now_unix,
                        meta: fresh.clone(),
                    },
                );
                cache_dirty = true;
            }
            fetched
        };

        let Some(meta) = meta else {
            // Network timeout or registry unavailable: degrade gracefully without stalling.
            continue;
        };

        if !meta.exists {
            // Skip warning for scoped npm packages that may live on a private registry.
            if !(spec.ecosystem == Ecosystem::Npm && spec.name.starts_with('@')) {
                findings.push(Finding {
                    rule_id: "PKG_NOT_FOUND".to_string(),
                    category: ThreatCategory::PackageSupplyChain,
                    severity: Severity::Medium,
                    summary: format!(
                        "Package `{}` was not found on {} (possible LLM hallucinated package name)",
                        spec.name,
                        spec.ecosystem.as_str()
                    ),
                    decoded_payload: None,
                    evidence: Some(command.trim().to_string()),
                    remediation: Some(
                        "Double-check whether the agent hallucinated this package name (Slopsquatting vector)."
                            .to_string(),
                    ),
                });
            }
            continue;
        }

        if let Some(created_at) = meta.created_at_unix {
            let age_days = now_unix.saturating_sub(created_at) / 86_400;
            if age_days < config.min_age_days {
                let dl_note = meta
                    .downloads
                    .map(|d| format!(", downloads: {d}"))
                    .unwrap_or_default();
                findings.push(Finding {
                    rule_id: "PKG_TOO_NEW".to_string(),
                    category: ThreatCategory::PackageSupplyChain,
                    severity: Severity::Critical,
                    summary: format!(
                        "Blocked newly published {} package `{}` (age: {age_days} days < {} days{dl_note})",
                        spec.ecosystem.as_str(),
                        spec.name,
                        config.min_age_days
                    ),
                    decoded_payload: None,
                    evidence: Some(command.trim().to_string()),
                    remediation: Some(
                        "Inspect the package source and maintainer before approving packages younger than 14 days."
                            .to_string(),
                    ),
                });
            }
        }
    }

    if cache_dirty {
        if let Some(path) = config.cache_path.as_deref() {
            let _ = save_cache(path, &cache);
        }
    }

    findings
}

/// Extract package install targets across npm/pnpm/yarn/bun, pip/uv/poetry/pdm, and cargo.
pub fn extract_package_installs(command: &str) -> Vec<PackageSpec> {
    let parsed = parse_shell(command);
    let mut specs = Vec::new();

    for seg in &parsed.segments {
        let Some((cmd, args)) = extract_command_and_args(&seg.tokens) else {
            continue;
        };
        collect_segment_packages(&cmd, args, &mut specs);
    }

    specs
}

fn collect_segment_packages(cmd: &str, args: &[String], out: &mut Vec<PackageSpec>) {
    match cmd {
        "npm" | "pnpm" | "bun" => {
            if let Some((sub, rest)) = args.split_first() {
                if matches!(sub.as_str(), "install" | "i" | "add") {
                    extract_args(rest, Ecosystem::Npm, NPM_VALUE_FLAGS, out);
                }
            }
        }
        "yarn" => {
            if let Some((sub, rest)) = args.split_first() {
                if sub == "add" {
                    extract_args(rest, Ecosystem::Npm, NPM_VALUE_FLAGS, out);
                }
            }
        }
        "pip" | "pip3" => {
            if let Some((sub, rest)) = args.split_first() {
                if sub == "install" {
                    extract_args(rest, Ecosystem::PyPi, PIP_VALUE_FLAGS, out);
                }
            }
        }
        "python" | "python3" | "py" => {
            // Handle `python -m pip install <pkg>`
            if args.len() >= 3 && args[0] == "-m" && args[1] == "pip" && args[2] == "install" {
                extract_args(&args[3..], Ecosystem::PyPi, PIP_VALUE_FLAGS, out);
            }
        }
        "uv" => {
            if args.first().map(String::as_str) == Some("add") {
                extract_args(&args[1..], Ecosystem::PyPi, PIP_VALUE_FLAGS, out);
            } else if args.len() >= 2 && args[0] == "pip" && args[1] == "install" {
                extract_args(&args[2..], Ecosystem::PyPi, PIP_VALUE_FLAGS, out);
            }
        }
        "poetry" | "pdm" => {
            if let Some((sub, rest)) = args.split_first() {
                if sub == "add" {
                    extract_args(rest, Ecosystem::PyPi, PIP_VALUE_FLAGS, out);
                }
            }
        }
        "cargo" => {
            if let Some((sub, rest)) = args.split_first() {
                if matches!(sub.as_str(), "add" | "install") {
                    extract_args(rest, Ecosystem::Crates, CARGO_VALUE_FLAGS, out);
                }
            }
        }
        _ => {}
    }
}

const NPM_VALUE_FLAGS: &[&str] = &[
    "--registry",
    "--prefix",
    "--cwd",
    "--tag",
    "--workspace",
    "-w",
];
const PIP_VALUE_FLAGS: &[&str] = &[
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "-t",
    "--target",
    "-e",
    "--editable",
    "--python",
    "--group",
];
const CARGO_VALUE_FLAGS: &[&str] = &[
    "--path",
    "--git",
    "--branch",
    "--tag",
    "--rev",
    "--features",
    "-F",
    "--registry",
    "--package",
    "-p",
    "--version",
    "--root",
    "--target",
    "--rename",
];

fn extract_args(
    args: &[String],
    ecosystem: Ecosystem,
    value_flags: &[&str],
    out: &mut Vec<PackageSpec>,
) {
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--" {
            continue;
        }
        if arg.starts_with('-') {
            if !arg.contains('=') && value_flags.contains(&arg.as_str()) {
                skip_next = true;
            }
            continue;
        }
        if is_local_or_url_spec(arg) {
            continue;
        }
        if let Some(name) = strip_version_spec(ecosystem, arg) {
            if !name.is_empty() {
                out.push(PackageSpec { ecosystem, name });
            }
        }
    }
}

fn is_local_or_url_spec(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    spec == "."
        || spec == ".."
        || spec.starts_with("./")
        || spec.starts_with("../")
        || spec.starts_with('/')
        || spec.starts_with(".\\")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("git+")
        || lower.starts_with("file:")
        || lower.starts_with("github:")
        || lower.ends_with(".whl")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
}

fn strip_version_spec(ecosystem: Ecosystem, raw: &str) -> Option<String> {
    let cleaned = raw.trim();
    if cleaned.is_empty() {
        return None;
    }
    let name = match ecosystem {
        Ecosystem::Npm => {
            if let Some(rest) = cleaned.strip_prefix('@') {
                // Scoped package `@scope/name@1.2.3` -> keep `@scope/name`.
                match rest.find('@') {
                    Some(idx) => &cleaned[..idx + 1],
                    None => cleaned,
                }
            } else {
                cleaned.split('@').next().unwrap_or(cleaned)
            }
        }
        Ecosystem::PyPi => {
            // Strip extras (`requests[socks]`) and PEP 440 version constraints (`>=`, `==`, `~=`, etc.).
            let end = cleaned
                .find(['[', '=', '>', '<', '!', '~', ';', '@'])
                .unwrap_or(cleaned.len());
            &cleaned[..end]
        }
        Ecosystem::Crates => cleaned.split('@').next().unwrap_or(cleaned),
    };
    let name = name.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn normalize_pkg_name(ecosystem: Ecosystem, name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    match ecosystem {
        // PEP 503 normalizes `_` and `.` to `-` on PyPI.
        Ecosystem::PyPi => lower.replace(['_', '.'], "-"),
        Ecosystem::Crates => lower.replace('_', "-"),
        Ecosystem::Npm => lower,
    }
}

fn is_known_popular(ecosystem: Ecosystem, normalized_name: &str) -> bool {
    top_packages_for(ecosystem).contains(&normalized_name)
}

/// Detect Damerau-Levenshtein distance-1 typosquats against Top packages.
/// Requires length >= 4 to prevent short legitimate package names (`zod`, `got`, `syn`, `url`) colliding.
fn find_typosquat_match(ecosystem: Ecosystem, normalized_name: &str) -> Option<&'static str> {
    if normalized_name.len() < 4 || normalized_name.starts_with('@') {
        return None;
    }
    for &popular in top_packages_for(ecosystem) {
        if popular.len() < 4 || popular == normalized_name {
            continue;
        }
        if damerau_levenshtein_is_one(normalized_name, popular) {
            return Some(popular);
        }
    }
    None
}

/// Fast exact check whether optimal string alignment (Damerau-Levenshtein) distance == 1:
/// single substitution, insertion, deletion, or adjacent character transposition.
pub fn damerau_levenshtein_is_one(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let (la, lb) = (ab.len(), bb.len());
    if la.abs_diff(lb) > 1 || ab == bb {
        return false;
    }

    if la == lb {
        // Find first mismatch; allow either 1 substitution or 1 adjacent swap.
        let mut i = 0;
        while i < la && ab[i] == bb[i] {
            i += 1;
        }
        if i == la {
            return false;
        }
        // Single substitution: remaining suffixes must match identically.
        if ab[i + 1..] == bb[i + 1..] {
            return true;
        }
        // Adjacent transposition: swap i and i+1, then remaining suffix must match.
        return i + 1 < la
            && ab[i] == bb[i + 1]
            && ab[i + 1] == bb[i]
            && ab[i + 2..] == bb[i + 2..];
    }

    // Ensure `shorter` has length `longer.len() - 1`: single insertion/deletion check.
    let (shorter, longer) = if la < lb { (ab, bb) } else { (bb, ab) };
    let mut i = 0;
    while i < shorter.len() && shorter[i] == longer[i] {
        i += 1;
    }
    shorter[i..] == longer[i + 1..]
}

fn fetch_npm(agent: &ureq::Agent, package: &str) -> Option<PackageMetadata> {
    let encoded = package.replace('/', "%2F");
    let url = format!("https://registry.npmjs.org/{encoded}");
    let (status, body) = get_json_bounded(agent, &url)?;
    if status == 404 {
        return Some(PackageMetadata {
            exists: false,
            created_at_unix: None,
            downloads: None,
        });
    }
    if status != 200 {
        return None;
    }
    let val: Value = serde_json::from_str(&body).ok()?;
    let created = val
        .get("time")
        .and_then(|t| t.get("created"))
        .and_then(Value::as_str)
        .and_then(parse_iso8601_unix);
    Some(PackageMetadata {
        exists: true,
        created_at_unix: created,
        downloads: None,
    })
}

fn fetch_pypi(agent: &ureq::Agent, package: &str) -> Option<PackageMetadata> {
    let url = format!("https://pypi.org/pypi/{package}/json");
    let (status, body) = get_json_bounded(agent, &url)?;
    if status == 404 {
        return Some(PackageMetadata {
            exists: false,
            created_at_unix: None,
            downloads: None,
        });
    }
    if status != 200 {
        return None;
    }
    let val: Value = serde_json::from_str(&body).ok()?;
    let mut earliest: Option<u64> = None;

    if let Some(releases) = val.get("releases").and_then(Value::as_object) {
        for files in releases.values().filter_map(Value::as_array) {
            for file in files {
                let ts = file
                    .get("upload_time_iso_8601")
                    .or_else(|| file.get("upload_time"))
                    .and_then(Value::as_str)
                    .and_then(parse_iso8601_unix);
                if let Some(t) = ts {
                    earliest = Some(earliest.map_or(t, |cur| cur.min(t)));
                }
            }
        }
    }

    if earliest.is_none() {
        if let Some(urls) = val.get("urls").and_then(Value::as_array) {
            for file in urls {
                let ts = file
                    .get("upload_time_iso_8601")
                    .or_else(|| file.get("upload_time"))
                    .and_then(Value::as_str)
                    .and_then(parse_iso8601_unix);
                if let Some(t) = ts {
                    earliest = Some(earliest.map_or(t, |cur| cur.min(t)));
                }
            }
        }
    }

    Some(PackageMetadata {
        exists: true,
        created_at_unix: earliest,
        downloads: None,
    })
}

fn fetch_crates(agent: &ureq::Agent, package: &str) -> Option<PackageMetadata> {
    let url = format!("https://crates.io/api/v1/crates/{package}");
    let (status, body) = get_json_bounded(agent, &url)?;
    if status == 404 {
        return Some(PackageMetadata {
            exists: false,
            created_at_unix: None,
            downloads: None,
        });
    }
    if status != 200 {
        return None;
    }
    let val: Value = serde_json::from_str(&body).ok()?;
    let krate = val.get("crate")?;
    let created = krate
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(parse_iso8601_unix);
    let downloads = krate.get("downloads").and_then(Value::as_u64);
    Some(PackageMetadata {
        exists: true,
        created_at_unix: created,
        downloads,
    })
}

fn get_json_bounded(agent: &ureq::Agent, url: &str) -> Option<(u16, String)> {
    let resp = agent
        .get(url)
        .header(
            "User-Agent",
            concat!("hookwall/", env!("CARGO_PKG_VERSION")),
        )
        .call()
        .ok()?;
    let status = resp.status().as_u16();
    let mut reader = resp
        .into_body()
        .into_reader()
        .take(MAX_REGISTRY_RESPONSE_BYTES);
    let mut buf = String::new();
    reader.read_to_string(&mut buf).ok()?;
    Some((status, buf))
}

/// Pure-Rust ISO-8601 UTC date parser (`YYYY-MM-DD...` -> Unix seconds), avoiding `chrono` bloat.
pub fn parse_iso8601_unix(ts: &str) -> Option<u64> {
    let b = ts.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year: i64 = ts.get(0..4)?.parse().ok()?;
    let month: u32 = ts.get(5..7)?.parse().ok()?;
    let day: u32 = ts.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || year < 1970 {
        return None;
    }
    let (hour, min, sec) = if b.len() >= 19 && (b[10] == b'T' || b[10] == b' ') {
        (
            ts.get(11..13)?.parse::<u64>().ok().unwrap_or(0),
            ts.get(14..16)?.parse::<u64>().ok().unwrap_or(0),
            ts.get(17..19)?.parse::<u64>().ok().unwrap_or(0),
        )
    } else {
        (0, 0, 0)
    };
    let days = days_from_civil(year, month, day)?;
    Some((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
}

/// Howard Hinnant's Gregorian calendar algorithm returning days since 1970-01-01.
fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days >= 0 {
        Some(days)
    } else {
        None
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_cache(path: &Path) -> HashMap<String, CacheEntry> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_cache(path: &Path, cache: &HashMap<String, CacheEntry>) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string(cache).unwrap_or_else(|_| "{}".to_string());
    fs::write(path, json)
}

fn top_packages_for(ecosystem: Ecosystem) -> &'static [&'static str] {
    match ecosystem {
        Ecosystem::Npm => TOP_NPM_PACKAGES,
        Ecosystem::PyPi => TOP_PYPI_PACKAGES,
        Ecosystem::Crates => TOP_CRATES_PACKAGES,
    }
}

/// Curated popular npm packages (stored lowercase) used for instant allow & typosquat checks.
const TOP_NPM_PACKAGES: &[&str] = &[
    "react",
    "react-dom",
    "react-router",
    "react-router-dom",
    "next",
    "nuxt",
    "vue",
    "svelte",
    "angular",
    "express",
    "fastify",
    "koa",
    "hono",
    "nest",
    "lodash",
    "underscore",
    "ramda",
    "axios",
    "node-fetch",
    "undici",
    "got",
    "superagent",
    "ky",
    "chalk",
    "picocolors",
    "kleur",
    "commander",
    "yargs",
    "minimist",
    "inquirer",
    "prompts",
    "ora",
    "boxen",
    "dotenv",
    "cross-env",
    "typescript",
    "ts-node",
    "tsx",
    "esbuild",
    "vite",
    "vitest",
    "webpack",
    "rollup",
    "parcel",
    "turbo",
    "babel",
    "swc",
    "eslint",
    "prettier",
    "biome",
    "jest",
    "mocha",
    "chai",
    "playwright",
    "cypress",
    "puppeteer",
    "zod",
    "yup",
    "joi",
    "ajv",
    "valibot",
    "dayjs",
    "moment",
    "date-fns",
    "luxon",
    "uuid",
    "nanoid",
    "cuid",
    "semver",
    "glob",
    "fast-glob",
    "globby",
    "minimatch",
    "chokidar",
    "rimraf",
    "mkdirp",
    "fs-extra",
    "execa",
    "shelljs",
    "concurrently",
    "nodemon",
    "pm2",
    "cors",
    "helmet",
    "morgan",
    "compression",
    "body-parser",
    "cookie-parser",
    "multer",
    "jsonwebtoken",
    "bcrypt",
    "bcryptjs",
    "argon2",
    "passport",
    "oauth",
    "mongoose",
    "prisma",
    "drizzle-orm",
    "sequelize",
    "typeorm",
    "knex",
    "pg",
    "mysql2",
    "sqlite3",
    "better-sqlite3",
    "redis",
    "ioredis",
    "bullmq",
    "kafkajs",
    "amqplib",
    "socket.io",
    "ws",
    "graphql",
    "apollo-server",
    "trpc",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "sass",
    "less",
    "styled-components",
    "emotion",
    "clsx",
    "classnames",
    "lucide-react",
    "framer-motion",
    "three",
    "d3",
    "chart.js",
    "recharts",
    "echarts",
    "sharp",
    "jimp",
    "canvas",
    "pdfkit",
    "xlsx",
    "csv-parser",
    "papaparse",
    "cheerio",
    "jsdom",
    "marked",
    "markdown-it",
    "highlight.js",
    "prismjs",
    "yaml",
    "js-yaml",
    "toml",
    "xml2js",
    "fast-xml-parser",
    "handlebars",
    "ejs",
    "pug",
    "mustache",
    "nunjucks",
    "winston",
    "pino",
    "debug",
    "log4js",
    "sentry",
    "stripe",
    "openai",
    "anthropic",
    "langchain",
    "ai",
    "tiktoken",
    "firebase",
    "supabase",
    "aws-sdk",
    "googleapis",
    "octokit",
    "nodemailer",
    "twilio",
    "sendgrid",
    "rxjs",
    "immer",
    "zustand",
    "redux",
    "mobx",
    "recoil",
    "jotai",
    "tanstack",
    "swr",
    "storybook",
    "husky",
    "lint-staged",
    "commitlint",
    "semantic-release",
];

/// Curated popular PyPI packages (PEP 503 normalized lowercase with `-`).
const TOP_PYPI_PACKAGES: &[&str] = &[
    "requests",
    "urllib3",
    "httpx",
    "aiohttp",
    "certifi",
    "charset-normalizer",
    "idna",
    "numpy",
    "scipy",
    "pandas",
    "polars",
    "matplotlib",
    "seaborn",
    "plotly",
    "scikit-learn",
    "xgboost",
    "lightgbm",
    "torch",
    "torchvision",
    "torchaudio",
    "tensorflow",
    "keras",
    "jax",
    "transformers",
    "tokenizers",
    "datasets",
    "accelerate",
    "diffusers",
    "safetensors",
    "onnx",
    "onnxruntime",
    "huggingface-hub",
    "sentence-transformers",
    "openai",
    "anthropic",
    "langchain",
    "langgraph",
    "llama-index",
    "tiktoken",
    "chromadb",
    "faiss-cpu",
    "qdrant-client",
    "pinecone",
    "flask",
    "django",
    "fastapi",
    "starlette",
    "uvicorn",
    "gunicorn",
    "hypercorn",
    "tornado",
    "bottle",
    "sanic",
    "quart",
    "streamlit",
    "gradio",
    "dash",
    "pydantic",
    "pydantic-settings",
    "attrs",
    "marshmallow",
    "sqlalchemy",
    "alembic",
    "psycopg2",
    "psycopg2-binary",
    "psycopg",
    "pymysql",
    "asyncpg",
    "aiosqlite",
    "pymongo",
    "motor",
    "redis",
    "celery",
    "kombu",
    "pika",
    "kafka-python",
    "boto3",
    "botocore",
    "s3transfer",
    "google-cloud-storage",
    "azure-storage-blob",
    "paramiko",
    "fabric",
    "cryptography",
    "pycryptodome",
    "pynacl",
    "bcrypt",
    "passlib",
    "pyjwt",
    "authlib",
    "pytest",
    "pytest-asyncio",
    "pytest-cov",
    "pytest-mock",
    "unittest",
    "hypothesis",
    "tox",
    "nox",
    "coverage",
    "mypy",
    "pyright",
    "ruff",
    "black",
    "isort",
    "flake8",
    "pylint",
    "bandit",
    "pre-commit",
    "click",
    "typer",
    "rich",
    "colorama",
    "tqdm",
    "loguru",
    "structlog",
    "sentry-sdk",
    "pyyaml",
    "ruamel-yaml",
    "tomli",
    "tomli-w",
    "python-dotenv",
    "environs",
    "jinja2",
    "mako",
    "markupsafe",
    "markdown",
    "beautifulsoup4",
    "lxml",
    "html5lib",
    "scrapy",
    "selenium",
    "playwright",
    "pillow",
    "opencv-python",
    "imageio",
    "scikit-image",
    "pypdf",
    "pypdf2",
    "pymupdf",
    "pdfplumber",
    "python-docx",
    "openpyxl",
    "xlrd",
    "xlsxwriter",
    "orjson",
    "ujson",
    "msgpack",
    "protobuf",
    "grpcio",
    "websockets",
    "python-multipart",
    "python-dateutil",
    "pytz",
    "arrow",
    "pendulum",
    "packaging",
    "setuptools",
    "wheel",
    "pip",
    "virtualenv",
    "poetry",
    "cython",
    "cffi",
    "psutil",
    "watchdog",
    "tenacity",
    "cachetools",
    "joblib",
    "dask",
    "ray",
];

/// Curated popular crates.io packages (normalized lowercase with `-`).
const TOP_CRATES_PACKAGES: &[&str] = &[
    "serde",
    "serde-json",
    "serde-yaml",
    "serde-derive",
    "toml",
    "tokio",
    "tokio-util",
    "tokio-stream",
    "async-trait",
    "futures",
    "futures-util",
    "rayon",
    "crossbeam",
    "crossbeam-channel",
    "parking-lot",
    "dashmap",
    "once-cell",
    "lazy-static",
    "anyhow",
    "thiserror",
    "eyre",
    "color-eyre",
    "miette",
    "clap",
    "structopt",
    "argh",
    "pico-args",
    "lexopt",
    "regex",
    "aho-corasick",
    "memchr",
    "glob",
    "globset",
    "walkdir",
    "ignore",
    "tempfile",
    "directories",
    "dirs",
    "camino",
    "reqwest",
    "ureq",
    "hyper",
    "http",
    "http-body",
    "tower",
    "tower-http",
    "axum",
    "actix-web",
    "rocket",
    "warp",
    "poem",
    "tonic",
    "prost",
    "tungstenite",
    "tokio-tungstenite",
    "rustls",
    "webpki-roots",
    "native-tls",
    "ring",
    "sha2",
    "sha1",
    "md-5",
    "blake3",
    "hmac",
    "aes-gcm",
    "chacha20poly1305",
    "argon2",
    "ed25519-dalek",
    "rand",
    "rand-core",
    "getrandom",
    "uuid",
    "ulid",
    "chrono",
    "time",
    "humantime",
    "jiff",
    "log",
    "env-logger",
    "tracing",
    "tracing-subscriber",
    "tracing-appender",
    "slog",
    "sqlx",
    "diesel",
    "rusqlite",
    "sea-orm",
    "postgres",
    "tokio-postgres",
    "redis",
    "mongodb",
    "sled",
    "rocksdb",
    "bytes",
    "bincode",
    "rmp-serde",
    "ciborium",
    "postcard",
    "base64",
    "hex",
    "url",
    "percent-encoding",
    "flate2",
    "zstd",
    "lz4",
    "tar",
    "zip",
    "csv",
    "quick-xml",
    "scraper",
    "pulldown-cmark",
    "handlebars",
    "tera",
    "askama",
    "minijinja",
    "nom",
    "pest",
    "winnow",
    "chumsky",
    "syn",
    "quote",
    "proc-macro2",
    "itertools",
    "smallvec",
    "tinyvec",
    "indexmap",
    "ahash",
    "fxhash",
    "hashbrown",
    "bitflags",
    "num-traits",
    "num-bigint",
    "ordered-float",
    "nalgebra",
    "ndarray",
    "image",
    "ratatui",
    "crossterm",
    "indicatif",
    "console",
    "owo-colors",
    "colored",
    "dialoguer",
    "inquire",
    "ctrlc",
    "nix",
    "libc",
    "windows",
    "windows-sys",
    "winapi",
    "bindgen",
    "cxx",
    "pyo3",
    "wasm-bindgen",
    "js-sys",
    "web-sys",
    "criterion",
    "proptest",
    "quickcheck",
    "insta",
    "wiremock",
    "mockito",
    "assert-cmd",
    "predicates",
    "pretty-assertions",
];

#[cfg(test)]
mod tests {
    use super::*;

    struct MockFetcher {
        responses: HashMap<(Ecosystem, String), Option<PackageMetadata>>,
        calls: std::cell::Cell<usize>,
    }

    impl MockFetcher {
        fn new(responses: HashMap<(Ecosystem, String), Option<PackageMetadata>>) -> Self {
            Self {
                responses,
                calls: std::cell::Cell::new(0),
            }
        }
    }

    impl RegistryFetcher for MockFetcher {
        fn fetch(
            &self,
            ecosystem: Ecosystem,
            package: &str,
            _timeout_ms: u64,
        ) -> Option<PackageMetadata> {
            self.calls.set(self.calls.get() + 1);
            self.responses
                .get(&(ecosystem, package.to_string()))
                .cloned()
                .flatten()
        }
    }

    #[test]
    fn extracts_packages_across_ecosystems_and_skips_bare_installs() {
        assert!(extract_package_installs("npm install").is_empty());
        assert!(extract_package_installs("pip install -r requirements.txt").is_empty());
        assert!(extract_package_installs("pip install -e .").is_empty());

        let npm = extract_package_installs("npm install -D lodash@^4.17.21 @types/node@22");
        assert_eq!(npm.len(), 2);
        assert_eq!(npm[0].name, "lodash");
        assert_eq!(npm[1].name, "@types/node");

        let pypi = extract_package_installs("uv pip install requests[security]>=2.31.0 reqeusts");
        assert_eq!(pypi.len(), 2);
        assert_eq!(pypi[0].name, "requests");
        assert_eq!(pypi[1].name, "reqeusts");

        let crates = extract_package_installs("cargo add serde@1.0 --features derive serd");
        assert_eq!(crates.len(), 2);
        assert_eq!(crates[0].name, "serde");
        assert_eq!(crates[1].name, "serd");
    }

    #[test]
    fn detects_typosquats_offline_with_zero_false_positives() {
        let cfg = PkgCheckConfig {
            enable_network: false,
            cache_path: None,
            ..Default::default()
        };
        let fetcher = MockFetcher::new(HashMap::new());

        for bad in [
            "pip install reqeusts",
            "npm install lodahs",
            "cargo add serd",
            "pnpm add expresss",
        ] {
            let findings = inspect_package_command_with(bad, &cfg, &fetcher, 1_800_000_000);
            assert!(
                findings.iter().any(|f| f.rule_id == "PKG_TYPOSQUAT"),
                "expected typosquat block for `{bad}`, got: {findings:?}"
            );
        }

        // Legitimate top packages pass silently with zero network fetches.
        for good in [
            "pip install requests pydantic",
            "npm install react lodash axios",
            "cargo add serde tokio clap",
        ] {
            let findings = inspect_package_command_with(good, &cfg, &fetcher, 1_800_000_000);
            assert!(
                findings.is_empty(),
                "false positive on `{good}`: {findings:?}"
            );
        }
        assert_eq!(fetcher.calls.get(), 0);
    }

    #[test]
    fn blocks_young_packages_uses_24h_cache_and_degrades_on_timeout() {
        let now = parse_iso8601_unix("2026-12-10T00:00:00Z").unwrap();
        let three_days_ago = parse_iso8601_unix("2026-12-07T00:00:00Z").unwrap();
        let mature = parse_iso8601_unix("2024-01-01T00:00:00Z").unwrap();

        let mut map = HashMap::new();
        map.insert(
            (Ecosystem::Npm, "ai-magic-helper-99".to_string()),
            Some(PackageMetadata {
                exists: true,
                created_at_unix: Some(three_days_ago),
                downloads: Some(12),
            }),
        );
        map.insert(
            (Ecosystem::Crates, "well-established-crate".to_string()),
            Some(PackageMetadata {
                exists: true,
                created_at_unix: Some(mature),
                downloads: Some(50_000),
            }),
        );
        // Simulate network timeout returning None.
        map.insert((Ecosystem::PyPi, "timeout-pkg-xyz".to_string()), None);

        let cache_file = std::env::temp_dir().join(format!(
            "hookwall_pkg_cache_test_{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&cache_file);

        let cfg = PkgCheckConfig {
            enable_network: true,
            cache_path: Some(cache_file.clone()),
            timeout_ms: 800,
            min_age_days: 14,
        };
        let fetcher = MockFetcher::new(map);

        // 1. Newly created package (<14d) is blocked and cached.
        let young =
            inspect_package_command_with("npm install ai-magic-helper-99", &cfg, &fetcher, now);
        assert!(young.iter().any(|f| f.rule_id == "PKG_TOO_NEW"));
        assert_eq!(fetcher.calls.get(), 1);

        // 2. Second call within 24h hits cache without invoking fetcher.
        let cached = inspect_package_command_with(
            "npm install ai-magic-helper-99",
            &cfg,
            &fetcher,
            now + 3600,
        );
        assert!(cached.iter().any(|f| f.rule_id == "PKG_TOO_NEW"));
        assert_eq!(fetcher.calls.get(), 1);

        // 3. Mature package passes.
        let ok =
            inspect_package_command_with("cargo add well-established-crate", &cfg, &fetcher, now);
        assert!(ok.is_empty());

        // 4. Network timeout degrades gracefully (does not block).
        let degraded =
            inspect_package_command_with("pip install timeout-pkg-xyz", &cfg, &fetcher, now);
        assert!(degraded.is_empty());

        let _ = fs::remove_file(&cache_file);
    }
}
