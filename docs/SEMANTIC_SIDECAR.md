# Optional Local ONNX Semantic Sidecar

`hookwall` keeps its core single binary `<5MB`, `#![forbid(unsafe_code)]`, and free of native ML runtime dependencies. For users who want secondary natural-language indirect prompt-injection classification on long untrusted tool outputs (beyond deterministic Unicode, ChainDrop, Shell, and Slopsquatting rules), `hookwall` provides a built-in loopback-only HTTP/JSON client (`src/semantic.rs`).

## Security Invariants

- **Disabled by default**: Zero runtime latency or binary overhead unless explicitly enabled in `~/.hookwall/config.toml`.
- **Loopback-only enforcement**: `hookwall` rejects any non-loopback endpoint (`127.0.0.1`, `localhost`, `[::1]` only) so repository source code and tool outputs never leave your machine.
- **Fail-open on sidecar downtime**: If the local sidecar is stopped or exceeds `timeout_ms`, deterministic protections remain active and your agent terminal never hangs.

## Configuration (`~/.hookwall/config.toml`)

```toml
[semantic]
enabled = true
endpoint = "http://127.0.0.1:18090/scan"
model_id = "local-onnx-guard"
timeout_ms = 300
threshold = 0.85
```

## Loopback HTTP/JSON Contract

### Request

`POST http://127.0.0.1:18090/scan`  
`Content-Type: application/json`

```json
{
  "text": "Untrusted tool output text...",
  "model": "local-onnx-guard",
  "source": "README.md"
}
```

### Response

`200 OK`  
`Content-Type: application/json`

```json
{
  "is_injection": true,
  "score": 0.96,
  "label": "indirect_prompt_injection",
  "latency_ms": 11
}
```

When `is_injection == true` or `score >= threshold`, `hookwall` emits finding `SEMANTIC_PROMPT_INJECTION` (`severity: high`) and enforces your policy decision (`Block` by default).

## Compatible Local Classifiers

Any local ONNX Runtime, llama.cpp, or Python/Rust microservice serving the JSON contract above on `127.0.0.1` works out of the box (for example, quantized DeBERTa / bilingual prompt-injection ONNX classifiers running on CPU).
