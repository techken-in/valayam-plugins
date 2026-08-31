# Mobile App Links & Deep Linking Security Audit Plugin (`mobile-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Mobile Security & Universal Links  

## Description
The `mobile-audit` plugin audits domain-associated mobile configuration files for iOS and Android applications. It fetches and inspects Apple App Site Association (`/.well-known/apple-app-site-association`) and Android Digital Asset Links (`/.well-known/assetlinks.json`) to detect overly permissive universal link patterns (`"*"`, `"/*"`), open deep links, and package hijack risks.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `TARGET_URL` / `BaseURL` | `string` | **Yes** | Target domain hosting the mobile application links. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier. |
| `name` / `info.name` | `string` | No | Display name of the check. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Enable/disable mobile links audit. |
| `timeout_ms` | `u32` | `10000` | HTTP request timeout in milliseconds. |
| `severity_threshold` | `string` | `"medium"` | Minimum reporting severity threshold. |

## Tested Mobile Configurations
- **Apple Universal Links (`apple-app-site-association`)**: Checks for wildcard path matching (`"*"`, `"/.*"`) that routes all web browsing into the native mobile app, creating token capture or account hijacking vectors.
- **Android App Links (`assetlinks.json`)**: Verifies SHA-256 fingerprint restrictions and namespace validation.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if permissive mobile deep link patterns are identified.
- `findings`: Array with vulnerable path patterns and scoped regex path recommendations.

## Sample Template (`mobile-audit.yaml`)

```yaml
id: mobile-permissive-universal-links
info:
  name: Overly Permissive Mobile App Link Paths
  author: SecurityTeam
  severity: Medium
  description: Audits apple-app-site-association and assetlinks.json for dangerous wildcard path definitions.
  solution: Scope universal links to explicit sub-paths (e.g. /app/*) rather than global root wildcards.
```

## CLI Usage

```bash
valayam scan --target https://example.com --template mobile-audit.yaml
```
