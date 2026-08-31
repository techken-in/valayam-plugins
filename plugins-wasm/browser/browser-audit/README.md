# Headless Browser Security Audit Plugin (`browser-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Browser Automation & Dynamic Analysis  

## Description
The `browser-audit` plugin performs dynamic web application analysis using browser-level inspection. It checks for client-side security controls, evaluates rendering vulnerabilities, verifies whether protective headers (`Content-Security-Policy`, `X-Frame-Options`) are respected by client runtimes, and supports stealth mode browsing.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `BaseURL` | `string` | **Yes** | Web application base URL to render and audit. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier. |
| `info.name` | `string` | No | Display name of the browser audit. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `headless` | `bool` | `true` | Run browser in headless mode. |
| `timeout_ms` | `u32` | `15000` | Page rendering and navigation timeout in milliseconds. |
| `stealth_mode` | `bool` | `false` | Enable anti-bot and fingerprint masking evasion. |

## Tested Browser Protections
- Missing frame-busting scripts / `X-Frame-Options` on sensitive UI routes.
- Missing CSP enforcement on dynamically rendered JavaScript frameworks (React, Angular, Vue).

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if browser-level security deficiencies are observed.
- `findings`: Array with browser findings and remediation guidance.

## Sample Template (`browser-audit.yaml`)

```yaml
id: browser-client-security-audit
info:
  name: Browser Client-Side Security Posture Audit
  author: SecurityTeam
  severity: Medium
  description: Renders pages in a headless runtime to detect missing frame protections and script boundaries.
  solution: Enforce strict CSP frame-ancestors and anti-clickjacking headers.
```

## CLI Usage

```bash
valayam scan --target https://example.com --template browser-audit.yaml
```
