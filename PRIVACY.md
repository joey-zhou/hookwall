# Privacy Policy — hookwall

**Effective Date:** January 2, 2027  
**Maintainer:** JoeyZhou (`https://github.com/joey-zhou/hookwall`)

## 1. Local-First Execution & Zero Telemetry

`hookwall` is an open-source, locally executed real-time hook firewall and security guardrail CLI for AI coding agents, distributed under the Apache-2.0 license.

- **No telemetry or analytics:** `hookwall` does not collect, transmit, sell, or share usage metrics, command histories, prompt contents, credentials, or personal data with the maintainer or any third party.
- **No developer-operated servers:** All rule matching, policy evaluation, and optional local ONNX inference execute 100% locally on your machine.

## 2. Data Processed Locally

When invoked as a pre-tool hook or CLI command, `hookwall` inspects tool inputs (such as shell commands, file paths, or MCP payloads) strictly in local memory and writes optional audit/decision logs solely to local paths configured by you.

## 3. Optional User-Initiated Downloads

If you explicitly run commands that download optional local ONNX classifier weights (for example from Hugging Face), the download request goes directly from your machine to the model host you selected.

## 4. Data Retention & Deletion

All configuration files, local rule policies, cached models, and audit logs live strictly on your machine and can be removed at any time by deleting those local files.

## 5. Contact

For privacy questions or security reports, open an issue at:  
https://github.com/joey-zhou/hookwall/issues
