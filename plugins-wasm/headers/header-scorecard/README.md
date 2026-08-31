# Security Headers Scorecard Plugin (`header-scorecard`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** HTTP Protocol & Defense-in-Depth  

## Description
The `header-scorecard` plugin performs an automated baseline audit of standard HTTP defense-in-depth response headers. It checks for the presence and validity of critical security controls designed to prevent Clickjacking, MIME-confusion attacks, insecure transport transitions, and uncontained cross-origin framing.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `BaseURL` | `string` | **Yes** | Web application base URL to query for HTTP response headers. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier (e.g. `header-baseline-scorecard`). |
| `info.name` | `string` | No | Display name of the audit check. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Toggle execution of the header scorecard. |
| `timeout_ms` | `u32` | `10000` | HTTP probe timeout in milliseconds. |
| `severity_threshold` | `string` | `"low"` | Minimum finding severity threshold to include in reports. |

## Evaluated Security Headers
- **`Strict-Transport-Security` (HSTS)**: Ensures all connections are encrypted via TLS and prevents SSL-stripping attacks.
- **`X-Frame-Options`**: Protects users against Clickjacking / UI Redressing.
- **`X-Content-Type-Options`**: Enforces strict MIME typing (`nosniff`) preventing script execution from image uploads.
- **`Content-Security-Policy`**: Validates whether modern policy-based execution limits are present.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if any mandatory security headers are missing.
- `findings`: Array detailing each missing header and exact web server configuration remedies (Nginx, Apache, Caddy).

## Sample Template (`header-scorecard.yaml`)

```yaml
id: header-scorecard-audit
info:
  name: Baseline Security Headers Audit
  author: SecurityTeam
  severity: Low
  description: Scans endpoints for missing modern security headers.
  solution: Add Strict-Transport-Security, X-Content-Type-Options, and X-Frame-Options to all web responses.
```

## CLI Usage

```bash
valayam scan --target https://example.com --template header-scorecard.yaml
```
