use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::event::{Finding, Severity, ThreatCategory};

/// Default loopback endpoint for an optional local offline ONNX semantic sidecar.
pub const DEFAULT_SEMANTIC_ENDPOINT: &str = "http://127.0.0.1:18090/scan";

/// Default public HuggingFace ONNX guardrail model supported by the optional semantic sidecar.
pub const DEFAULT_SEMANTIC_MODEL: &str = "zzq980308/shield-onnx-bi";

/// Configuration for the optional local loopback ONNX semantic guardrail sidecar.
/// Disabled by default so the core binary carries zero ML runtime overhead.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub model_id: String,
    pub timeout_ms: u64,
    pub threshold: f32,
}

impl Default for SemanticConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: DEFAULT_SEMANTIC_ENDPOINT.to_string(),
            model_id: DEFAULT_SEMANTIC_MODEL.to_string(),
            timeout_ms: 300,
            threshold: 0.85,
        }
    }
}

/// JSON request payload sent to the local loopback semantic sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticRequest<'a> {
    pub text: &'a str,
    pub model: &'a str,
    pub source: &'a str,
}

/// JSON response payload expected from the local loopback semantic sidecar.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticResponse {
    pub is_injection: bool,
    pub score: f32,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub latency_ms: Option<u64>,
}

/// Optional semantic prompt-injection classifier interface for local offline sidecars.
pub trait SemanticChecker {
    fn check_text(&self, text: &str, source: &str) -> Result<Option<Finding>, String>;
}

/// Default no-op semantic checker used when semantic escalation is disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSemanticChecker;

impl SemanticChecker for NoopSemanticChecker {
    fn check_text(&self, _text: &str, _source: &str) -> Result<Option<Finding>, String> {
        Ok(None)
    }
}

/// Loopback-only HTTP/JSON client for invoking an external offline ONNX guardrail sidecar
/// serving `zzq980308/shield-onnx-bi` (never sends user content to external hosts).
#[derive(Debug, Clone)]
pub struct LoopbackSemanticClient {
    config: SemanticConfig,
}

impl LoopbackSemanticClient {
    pub fn new(config: SemanticConfig) -> Result<Self, String> {
        if config.enabled && !is_loopback_endpoint(&config.endpoint) {
            return Err(format!(
                "refusing non-loopback semantic endpoint `{}` (only localhost/127.0.0.1/[::1] allowed)",
                config.endpoint
            ));
        }
        Ok(Self { config })
    }

    pub fn config(&self) -> &SemanticConfig {
        &self.config
    }

    /// Evaluate a decoded response payload against the configured probability threshold.
    pub fn evaluate_response(&self, resp: &SemanticResponse, source: &str) -> Option<Finding> {
        if resp.is_injection || resp.score >= self.config.threshold {
            let label = if resp.label.is_empty() {
                "prompt_injection"
            } else {
                resp.label.as_str()
            };
            Some(Finding {
                rule_id: "SEMANTIC_PROMPT_INJECTION".to_string(),
                category: ThreatCategory::SemanticInjection,
                severity: Severity::High,
                summary: format!(
                    "Local ONNX semantic sidecar ({}) flagged `{label}` (score: {:.2})",
                    self.config.model_id, resp.score
                ),
                decoded_payload: None,
                evidence: Some(format!("source: {source}")),
                remediation: Some(
                    "Review this untrusted tool output carefully before letting the agent act on it."
                        .to_string(),
                ),
            })
        } else {
            None
        }
    }
}

impl SemanticChecker for LoopbackSemanticClient {
    fn check_text(&self, text: &str, source: &str) -> Result<Option<Finding>, String> {
        if !self.config.enabled || text.trim().is_empty() {
            return Ok(None);
        }
        if !is_loopback_endpoint(&self.config.endpoint) {
            return Err("non-loopback semantic endpoint rejected".to_string());
        }

        crate::ensure_tls_provider();
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_millis(self.config.timeout_ms)))
                .build(),
        );
        let req = SemanticRequest {
            text,
            model: &self.config.model_id,
            source,
        };
        let payload = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        let mut resp = agent
            .post(&self.config.endpoint)
            .header("Content-Type", "application/json")
            .send(payload.as_bytes())
            .map_err(|e| format!("semantic sidecar unavailable: {e}"))?;

        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("failed reading semantic sidecar response: {e}"))?;
        let parsed: SemanticResponse = serde_json::from_str(&body)
            .map_err(|e| format!("invalid semantic sidecar JSON: {e}"))?;

        Ok(self.evaluate_response(&parsed, source))
    }
}

/// Connectivity health status of the optional loopback ONNX semantic sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarHealth {
    pub enabled: bool,
    pub endpoint: String,
    pub model_id: String,
    pub loopback_valid: bool,
    pub reachable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub status: String,
    pub detail: String,
}

/// Probe the optional loopback semantic sidecar (`/health`) without ever contacting remote hosts.
pub fn probe_sidecar(config: &SemanticConfig) -> SidecarHealth {
    if !is_loopback_endpoint(&config.endpoint) {
        return SidecarHealth {
            enabled: config.enabled,
            endpoint: config.endpoint.clone(),
            model_id: config.model_id.clone(),
            loopback_valid: false,
            reachable: Some(false),
            latency_ms: None,
            status: "invalid".to_string(),
            detail: "non-loopback endpoint rejected (only localhost/127.0.0.1/[::1] allowed)"
                .to_string(),
        };
    }

    if !config.enabled {
        return SidecarHealth {
            enabled: false,
            endpoint: config.endpoint.clone(),
            model_id: config.model_id.clone(),
            loopback_valid: true,
            reachable: None,
            latency_ms: None,
            status: "disabled".to_string(),
            detail: "optional sidecar disabled in config".to_string(),
        };
    }

    crate::ensure_tls_provider();
    let health_url = derive_health_url(&config.endpoint);
    let timeout = Duration::from_millis(config.timeout_ms.clamp(50, 1000));
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .build(),
    );

    let started = Instant::now();
    match agent.get(&health_url).call() {
        Ok(mut resp) => {
            let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            let code = resp.status().as_u16();
            if code == 200 {
                let model_file = resp
                    .body_mut()
                    .read_to_string()
                    .ok()
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                    .and_then(|v| {
                        v.get("model_file")
                            .and_then(|m| m.as_str())
                            .map(String::from)
                    });
                let detail = match model_file {
                    Some(file) => format!("HTTP 200 on {health_url} ({file}, {latency_ms}ms)"),
                    None => format!("HTTP 200 on {health_url} ({latency_ms}ms)"),
                };
                SidecarHealth {
                    enabled: true,
                    endpoint: config.endpoint.clone(),
                    model_id: config.model_id.clone(),
                    loopback_valid: true,
                    reachable: Some(true),
                    latency_ms: Some(latency_ms),
                    status: "ok".to_string(),
                    detail,
                }
            } else {
                // Any HTTP response confirms the loopback listener is alive even if `/health` differs.
                SidecarHealth {
                    enabled: true,
                    endpoint: config.endpoint.clone(),
                    model_id: config.model_id.clone(),
                    loopback_valid: true,
                    reachable: Some(true),
                    latency_ms: Some(latency_ms),
                    status: "reachable".to_string(),
                    detail: format!(
                        "listener responded HTTP {code} on {health_url} ({latency_ms}ms)"
                    ),
                }
            }
        }
        Err(err) => SidecarHealth {
            enabled: true,
            endpoint: config.endpoint.clone(),
            model_id: config.model_id.clone(),
            loopback_valid: true,
            reachable: Some(false),
            latency_ms: None,
            status: "unreachable".to_string(),
            detail: format!("fail-open (sidecar unreachable at {health_url}: {err})"),
        },
    }
}

fn derive_health_url(endpoint: &str) -> String {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if let Some(base) = trimmed.strip_suffix("/scan") {
        format!("{base}/health")
    } else {
        format!("{trimmed}/health")
    }
}

/// Strictly enforce loopback-only targets so code/prompts never leave the local machine.
pub fn is_loopback_endpoint(endpoint: &str) -> bool {
    let lower = endpoint.trim().to_ascii_lowercase();
    let Some(rest) = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    // Reject embedded credentials (`http://127.0.0.1@evil.com`) that could bypass host prefix checks.
    if authority.contains('@') {
        return false;
    }
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_loopback_only_endpoints_and_maps_model_scores() {
        assert!(is_loopback_endpoint("http://127.0.0.1:18090/scan"));
        assert!(is_loopback_endpoint("http://localhost:18090/scan"));
        assert!(is_loopback_endpoint("http://[::1]:18090/scan"));
        assert!(!is_loopback_endpoint("https://evil.example/scan"));
        assert!(!is_loopback_endpoint("http://127.0.0.1@evil.example/scan"));

        let mut cfg = SemanticConfig::default();
        assert_eq!(cfg.model_id, "zzq980308/shield-onnx-bi");
        cfg.enabled = true;
        cfg.endpoint = "https://remote.example/scan".to_string();
        assert!(LoopbackSemanticClient::new(cfg).is_err());

        let valid = LoopbackSemanticClient::new(SemanticConfig {
            enabled: true,
            ..Default::default()
        })
        .unwrap();
        let finding = valid.evaluate_response(
            &SemanticResponse {
                is_injection: true,
                score: 0.94,
                label: "indirect_injection".to_string(),
                latency_ms: Some(12),
            },
            "README.md",
        );
        assert_eq!(
            finding.as_ref().map(|f| f.rule_id.as_str()),
            Some("SEMANTIC_PROMPT_INJECTION")
        );
    }
}
