# CORS Audit Plugin (`cors-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Web Application Security  

## Description
The `cors-audit` plugin analyzes Cross-Origin Resource Sharing (CORS) configurations on target web servers. It tests preflight and standard requests with untrusted and arbitrary origins (such as `https://evil.com` and `null`) and evaluates `Access-Control-Allow-Origin` reflection alongside `Access-Control-Allow-Credentials`.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `BaseURL` / `TARGET_URL` | `string` | **Yes** | Base URL of the endpoint to evaluate CORS headers against. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier (e.g. `cors-misconfig-check`). |
| `name` / `info.name` | `string` | No | Display name for the template. |
| `info.severity` | `string` | No | Base severity rating. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Enable or disable CORS audit scanning. |
| `timeout_ms` | `u32` | `10000` | HTTP request timeout in milliseconds. |
| `severity_threshold` | `string` | `"medium"` | Minimum reporting severity threshold (`"low"`, `"medium"`, `"high"`). |

## Vulnerability Detection Logic
- **High Severity**: `Access-Control-Allow-Origin: https://evil.com` combined with `Access-Control-Allow-Credentials: true` (Allows cross-origin credentialed data theft).
- **Medium Severity**: Insecure wildcard `Access-Control-Allow-Origin: *` on authenticated endpoints or unvalidated origin reflection.

## Outputs
Returns a `WasmOutput` object with:
- `matched`: `true` if an insecure CORS policy is detected.
- `findings`: Array with detailed remediation guidance.

## Sample Template (`cors-audit.yaml`)

```yaml
id: cors-arbitrary-origin-reflection
info:
  name: Insecure CORS Arbitrary Origin Reflection
  author: SecurityTeam
  severity: High
  description: Checks if the target server reflects untrusted origin headers with credential support.
  solution: Maintain an explicit whitelist of trusted origins and avoid wildcard reflection when credentials are used.
```

## CLI Usage

```bash
valayam scan --target https://example.com --template cors-audit.yaml
```
