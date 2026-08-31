# OAuth & OIDC Security Audit Plugin (`oauth-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Authentication & Identity Security  

## Description
The `oauth-audit` plugin assesses OAuth 2.0 and OpenID Connect (OIDC) identity provider endpoints. It queries standard discovery manifests (`/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`) to detect unencrypted transport endpoints (HTTP instead of HTTPS) and legacy, vulnerable authorization flows (Implicit Grant flow with `response_types_supported: ["token"]`).

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `TARGET_URL` / `BaseURL` | `string` | **Yes** | Identity provider base URL (e.g. `https://auth.example.com`). |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier (e.g. `oauth-misconfiguration-audit`). |
| `name` / `info.name` | `string` | No | Display name for the check. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Toggle execution of the OAuth audit scanner. |
| `timeout_ms` | `u32` | `10000` | Network request timeout in milliseconds. |
| `severity_threshold` | `string` | `"medium"` | Minimum reporting severity threshold. |

## Evaluated Security Risks
- **Insecure OAuth Transport (High)**: Identity provider exposes non-TLS `http://` URLs in authorization, token, or userinfo endpoints, enabling credential and code interception.
- **Implicit Grant Flow Enabled (Medium)**: Discovery document advertises support for the deprecated OAuth 2.0 Implicit Grant flow (`response_types_supported` containing `token`).

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if authentication or discovery misconfigurations are detected.
- `findings`: Array with explicit OIDC configuration diffs and remediation recommendations.

## Sample Template (`oauth-audit.yaml`)

```yaml
id: oauth-security-posture-audit
info:
  name: OAuth & OIDC Discovery Configuration Audit
  author: SecurityTeam
  severity: High
  description: Verifies strict HTTPS enforcement and deprecated flow restrictions on OAuth identity endpoints.
  solution: Enforce Authorization Code flow with PKCE (RFC 7636) and disallow non-HTTPS endpoints.
```

## CLI Usage

```bash
valayam scan --target https://auth.example.com --template oauth-audit.yaml
```
