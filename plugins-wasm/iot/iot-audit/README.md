# IoT & Embedded Device Security Audit Plugin (`iot-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** IoT & Embedded System Security  

## Description
The `iot-audit` plugin fingerprints and audits Internet of Things (IoT), SCADA, and embedded web server interfaces. It identifies embedded HTTP servers (`GoAhead-Webs`, `RomPager`, `lighttpd`, `App-Webs`), unauthenticated administrative setup portals (`/setup`, `/cgi-bin/config.exp`, `/info`), and default embedded credentials.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `TARGET_URL` / `BaseURL` | `string` | **Yes** | IP or hostname of the embedded device or IoT gateway. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier. |
| `name` / `info.name` | `string` | No | Display name of the IoT audit. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Toggle execution of the IoT audit scanner. |
| `timeout_ms` | `u32` | `10000` | Network request timeout in milliseconds. |
| `severity_threshold` | `string` | `"medium"` | Reporting severity filter. |

## Tested Embedded Paths & Headers
- **Server Signatures**: `GoAhead`, `RomPager`, `App-Webs`, `Boa`, `mini_httpd`.
- **Exposed Endpoints**: `/setup`, `/cgi-bin/config.exp`, `/info`, `/management`.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if exposed embedded interfaces are detected.
- `findings`: Array with device model details and network segmentation guidance.

## Sample Template (`iot-audit.yaml`)

```yaml
id: iot-unauthenticated-portal-audit
info:
  name: Embedded IoT Setup Portal Exposure
  author: SecurityTeam
  severity: High
  description: Scans for exposed embedded device setup interfaces and unauthenticated CGI scripts.
  solution: Disable external web access to IoT management interfaces and place behind a VPN.
```

## CLI Usage

```bash
valayam scan --target https://192.168.1.1 --template iot-audit.yaml
```
