# WAF Bypass & Evasion Verification Plugin (`waf-bypass-verify`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Firewall & Defense Verification  

## Description
The `waf-bypass-verify` plugin tests whether Web Application Firewalls (WAF) and reverse proxy filters can be bypassed using payload mutation techniques. It verifies HTTP Transfer-Encoding chunked smuggling bypasses, full-width Unicode normalization bypasses (`%EF%BC%9Cscript%EF%BC%9E`), and HTTP Parameter Pollution (HPP).

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `BaseURL` | `string` | **Yes** | Web application target URL behind a WAF or reverse proxy. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Identifier for the WAF verification template. |
| `name` / `info.name` | `string` | No | Display name of the verification check. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Toggle execution of the WAF evasion verification module. |
| `timeout_ms` | `u32` | `10000` | HTTP request timeout in milliseconds. |
| `severity_threshold` | `string` | `"high"` | Minimum finding reporting threshold. |

## Tested Evasion Techniques
- **Transfer-Encoding Chunked Bypass**: Sends `Transfer-Encoding: chunked` payloads to test if upstream WAFs fail to inspect chunked request bodies while origin servers execute them.
- **Unicode Normalization Evasion**: Tests full-width/compatibility characters (`＜script＞`) that bypass regex filters before backend NFKC/NFD normalization.
- **HTTP Parameter Pollution (HPP)**: Duplicates parameters (`param=val1&param=val2`) to test precedence discrepancies between WAF and backend framework.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if an evasion payload successfully bypassed filtering and returned `200 OK`.
- `findings`: Array detailing the bypass mechanism and WAF rule updates.

## Sample Template (`waf-bypass-verify.yaml`)

```yaml
id: waf-evasion-verification
info:
  name: WAF Payload Mutation Bypass Verification
  author: SecurityTeam
  severity: High
  description: Tests WAF inspection integrity against chunked encoding and unicode normalization attacks.
  solution: Normalize inputs prior to WAF inspection and enforce strict HTTP RFC compliance on chunked streams.
```

## CLI Usage

```bash
valayam scan --target https://example.com --template waf-bypass-verify.yaml
```
