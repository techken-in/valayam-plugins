# Static Application Security Testing Plugin (`code-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** SAST & Source Code Security  

## Description
The `code-audit` plugin performs multi-language static code analysis (SAST) on local source repositories and remote codebase exports. It detects hardcoded secrets (API keys, AWS credentials, JWTs, private keys), dangerous taint sinks (`eval`, `exec`, `system`, SQL string concatenation), CI/CD pipeline script flaws, and exposed client secrets.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `TARGET_URL` | `string` | **Yes** | Path or URL to the target codebase / repository for scanning. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | **Yes** | ID with sub-check prefix: `sast_secrets`, `sast_taint`, `cicd_audit`, `client_secret_audit`, `sbom_audit`. |
| `info.name` | `string` | No | Name of the SAST audit rule. |
| `info.severity` | `string` | No | Severity level (`Critical`, `High`, `Medium`, `Low`). |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `target_dir` | `string` | `"."` | Local filesystem directory path to analyze. |
| `languages` | `array<string>` | `[]` | Language filter (e.g. `["rust", "python", "javascript", "go"]`). |
| `ignore_paths` | `array<string>` | `[]` | List of glob patterns/paths to exclude (e.g. `["node_modules", "target"]`). |

## Sub-Check Modules
- **`sast_secrets`**: Scans files for exposed API keys, bearer tokens, AWS credentials, and database passwords.
- **`sast_taint`**: Identifies unvalidated user inputs reaching execution/query sinks.
- **`cicd_audit`**: Inspects `.github/workflows`, `.gitlab-ci.yml`, and Jenkinsfiles for unpinned actions and secret leaks.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if hardcoded secrets or taint sinks are identified.
- `findings`: Array detailing file path, line numbers, matched secret patterns, and remediation.

## Sample Template (`sast-secrets-check.yaml`)

```yaml
id: sast_secrets-high-entropy-keys
info:
  name: High-Entropy Secrets & Key Leak Detection
  author: SecurityTeam
  severity: Critical
  description: Scans source code for leaked private keys, API credentials, and AWS access keys.
  solution: Revoke leaked credentials and use a secrets manager (Vault, AWS Secrets Manager).
```

## CLI Usage

```bash
valayam scan --target ./src --template sast-secrets-check.yaml
```
