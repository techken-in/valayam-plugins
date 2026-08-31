# DOM Redirect Audit Plugin (`dom-redirect-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Client-Side Web Vulnerabilities  

## Description
The `dom-redirect-audit` plugin detects Client-Side DOM-based Open Redirect vulnerabilities in inline scripts and external JavaScript assets. It inspects HTML and script payloads for insecure assignment patterns where attacker-controllable DOM sources (`location.hash`, `location.search`, `window.location`) are fed directly into client-side navigation sinks (`location.href`, `location.replace`, `window.location`).

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `BaseURL` / `TARGET_URL` | `string` | **Yes** | Web application target URL to inspect for DOM redirect patterns. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Identifier for the template check. |
| `info.name` | `string` | No | Descriptive name of the vulnerability template. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Toggle execution of the DOM redirect audit. |
| `timeout_ms` | `u32` | `10000` | HTTP request timeout in milliseconds. |
| `severity_threshold` | `string` | `"high"` | Severity filter for reporting findings. |

## Sinks & Sources Audited
- **DOM Sources**: `location.hash`, `location.search`, `window.location.search`, `document.referrer`.
- **DOM Sinks**: `window.location = ...`, `location.href = ...`, `location.replace(...)`, `location.assign(...)`.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if dangerous client-side redirect logic is detected.
- `findings`: Array with matching source/sink code extracts and mitigation guidance.

## Sample Template (`dom-redirect-audit.yaml`)

```yaml
id: dom-open-redirect-detection
info:
  name: Client-Side DOM Open Redirect Detection
  author: SecurityTeam
  severity: High
  description: Scans client-side scripts for untrusted sources driving navigation sinks.
  solution: Sanitize and validate all destination URLs against an allowlist before performing client-side redirection.
```

## CLI Usage

```bash
valayam scan --target https://example.com --template dom-redirect-audit.yaml
```
