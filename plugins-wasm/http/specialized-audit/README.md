# Specialized Audit Plugin (`specialized-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Extended & Specialized Protocols  

## Description
The `specialized-audit` plugin routes specialized vulnerability scanning workloads including parameter fuzzers, SCADA/ICS web interfaces, custom scripting modules, WAF detection heuristics, and dynamic token extractors. Sub-modules activate dynamically based on template ID prefixes (`fuzzer*`, `nuclei_compat*`, `scada_audit*`, `scripting*`, `waf_detect*`, `extractors*`).

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `TARGET_URL` | `string` | **Yes** | The base target URL to fuzz or inspect (e.g. `https://target.com`). |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | **Yes** | Template ID with specific prefix: `fuzzer-`, `scada_audit-`, `waf_detect-`, `scripting-`, etc. |
| `info.name` | `string` | No | Display name of the audit check. |
| `info.severity` | `string` | No | Severity level (`Critical`, `High`, `Medium`, `Low`, `Info`). |
| `requests` | `array` | No | Optional HTTP request specifications for compatibility checks. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Toggle execution of the specialized scanner module. |
| `timeout_ms` | `u32` | `10000` | Network request timeout in milliseconds per probe. |
| `severity_threshold` | `string` | `"medium"` | Minimum severity level to record in findings output. |

## Sub-Module Operations
- **`fuzzer*`**: Injects SQLi, XSS, and Path Traversal boundary payloads and evaluates 500-series server error crash responses.
- **`scada_audit*`**: Probes for Modbus/BACnet web gateways, Siemens S7 web endpoints, and unauthenticated HMI panels.
- **`waf_detect*`**: Sends trigger probes to discover Cloudflare, AWS WAF, Akamai, Imperva, and ModSecurity signatures.
- **`scripting*`**: Executes lightweight sandboxed test scripts against target endpoints.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `bool` — `true` if anomalies, crashes, or exposed specialized endpoints were discovered.
- `count`: `usize` — Total findings produced.
- `findings`: Array of `Finding` records.

## Sample Template (`fuzzer-crash-check.yaml`)

```yaml
id: fuzzer-sql-injection-probe
info:
  name: Fuzzing Error Crash Detection
  author: SecurityTeam
  severity: High
  description: Fuzzes target URL query parameters to identify unhandled backend exceptions.
  solution: Implement strict input validation and parameterized queries.
```

## CLI Usage

```bash
# Scan using specialized fuzzer
valayam scan --target https://example.com --template fuzzer-sql-injection-probe.yaml
```
