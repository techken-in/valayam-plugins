# Dependency Exposure Audit Plugin (`dependency-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Supply Chain & Dependency Security  

## Description
The `dependency-audit` plugin detects publicly accessible project manifest and lockfile assets (such as `/package.json`, `/package-lock.json`, `/Cargo.toml`, `/requirements.txt`, `/go.mod`) on web servers. Publicly accessible dependency manifests allow attackers to enumerate exact internal package versions and cross-reference known CVE vulnerabilities.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `TARGET_URL` / `BaseURL` | `string` | **Yes** | Base URL of the web server to test for exposed manifest files. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Identifier for the template check. |
| `name` / `info.name` | `string` | No | Display name of the check. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Enable/disable dependency manifest exposure testing. |
| `timeout_ms` | `u32` | `10000` | HTTP request timeout in milliseconds. |
| `severity_threshold` | `string` | `"medium"` | Minimum reporting severity threshold. |

## Tested Exposure Paths
- `/package.json`
- `/package-lock.json`
- `/yarn.lock`
- `/requirements.txt`
- `/Pipfile`
- `/go.mod`
- `/Cargo.toml`

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if valid project dependency files are publicly downloadable.
- `findings`: Array with exposed file URLs and web server access restriction recommendations.

## Sample Template (`dependency-exposure-audit.yaml`)

```yaml
id: dependency-manifest-exposure
info:
  name: Exposed Public Dependency Manifests
  author: SecurityTeam
  severity: High
  description: Detects public web root exposure of internal package dependency lockfiles.
  solution: Configure the web server (Nginx/Apache) to block access to .json, .lock, and manifest files.
```

## CLI Usage

```bash
valayam scan --target https://example.com --template dependency-exposure-audit.yaml
```
