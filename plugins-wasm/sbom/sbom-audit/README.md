# SBOM Security Audit Plugin (`sbom-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Supply Chain & SBOM Security  

## Description
The `sbom-audit` plugin checks for exposed Software Bill of Materials (SBOM) metadata and specification files on web applications and API gateways. It probes standard CycloneDX, SPDX, and `.well-known/sbom` paths to identify unauthenticated exposure of internal architecture, library licenses, and component inventories.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `BaseURL` / `TARGET_URL` | `string` | **Yes** | Base URL of the target application. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier. |
| `name` / `info.name` | `string` | No | Name of the SBOM audit check. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Enable/disable SBOM exposure testing. |
| `timeout_ms` | `u32` | `10000` | HTTP probe timeout in milliseconds. |
| `severity_threshold` | `string` | `"low"` | Minimum reporting severity threshold. |

## Probed SBOM Endpoints
- `/sbom.json`
- `/bom.json`
- `/.well-known/sbom`
- `/cyclonedx.json`
- `/spdx.json`

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if an accessible SBOM file is found.
- `findings`: Array with the exposed URL, schema format (CycloneDX/SPDX), and access control remedies.

## Sample Template (`sbom-audit.yaml`)

```yaml
id: sbom-endpoint-exposure
info:
  name: Software Bill of Materials Exposure Audit
  author: SecurityTeam
  severity: Low
  description: Verifies whether internal SBOM files are exposed to unauthenticated users.
  solution: Place SBOM documents behind authenticated internal development portals.
```

## CLI Usage

```bash
valayam scan --target https://example.com --template sbom-audit.yaml
```
