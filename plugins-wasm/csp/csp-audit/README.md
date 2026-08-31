# Content Security Policy Audit Plugin (`csp-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** HTTP Header & XSS Defense Security  

## Description
The `csp-audit` plugin analyzes the target web server's `Content-Security-Policy` (CSP) header against industry standards (OWASP, Mozilla CSP Specs). It checks for missing policies, weak directives, dangerous wildcards (`*`), `'unsafe-inline'`, `'unsafe-eval'`, insecure endpoints in `connect-src`/`form-action`, and missing `object-src`/`frame-ancestors` directives.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `BaseURL` / `TARGET_URL` | `string` | **Yes** | Web application target URL to fetch and evaluate CSP headers. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier (e.g. `csp-strength-audit`). |
| `info.name` | `string` | No | Name of the CSP security audit. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Enable/disable CSP security evaluation. |
| `timeout_ms` | `u32` | `10000` | HTTP request timeout in milliseconds. |
| `severity_threshold` | `string` | `"medium"` | Filter findings below this severity level. |

## Directive Checks & CVSS Matrix
| Directive | Weak Patterns | Missing Severity | Weak Severity | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `script-src` | `*`, `'unsafe-inline'`, `'unsafe-eval'` | Medium | Critical | Use cryptographically secure nonces or hashes. |
| `object-src` | `*` | High | High | Set to `'none'` to disable plugin execution. |
| `default-src` | `*` | Medium | High | Define strict default origins. |
| `frame-ancestors` | `*` | Medium | Medium | Restrict framing to protect against Clickjacking. |
| `base-uri` | `*` | Low | Medium | Restrict `<base>` tags to `'self'`. |

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if missing or insecure CSP configurations are found.
- `findings`: Array with CVSS score, CWE mapping, and directive-specific mitigation steps.

## Sample Template (`csp-audit.yaml`)

```yaml
id: csp-comprehensive-audit
info:
  name: Content Security Policy Vulnerability Audit
  author: SecurityTeam
  severity: Medium
  description: Audits web applications for missing or improperly configured CSP headers.
  solution: Implement a strict CSP policy with nonce-based script-src and object-src 'none'.
```

## CLI Usage

```bash
valayam scan --target https://example.com --template csp-audit.yaml
```
