# API Schema Drift & Swagger Audit Plugin (`schema-drift`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** API Security & Shadow API Detection  

## Description
The `schema-drift` plugin audits web servers for publicly exposed OpenAPI (Swagger) specifications, API documentation interfaces, and schema drift artifacts. Unrestricted exposure of API schemas helps attackers map shadow APIs, unauthenticated admin routes, and legacy undocumented endpoints.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `BaseURL` / `TARGET_URL` | `string` | **Yes** | Base URL of the API gateway or backend server. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier. |
| `name` / `info.name` | `string` | No | Display name of the audit check. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Toggle execution of the schema drift module. |
| `timeout_ms` | `u32` | `10000` | HTTP request timeout in milliseconds. |
| `severity_threshold` | `string` | `"low"` | Reporting severity filter. |

## Tested Schema Endpoints
- `/openapi.json`
- `/swagger.json`
- `/api-docs`
- `/v3/api-docs`
- `/v2/api-docs`

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if public Swagger/OpenAPI endpoints are discovered.
- `findings`: Array with exposed schema URLs and authorization recommendations.

## Sample Template (`schema-drift-audit.yaml`)

```yaml
id: openapi-public-swagger-exposure
info:
  name: OpenAPI / Swagger Specification Exposure
  author: SecurityTeam
  severity: Low
  description: Scans for publicly accessible Swagger and OpenAPI documentation.
  solution: Disable Swagger UI and JSON specs in production or require authentication.
```

## CLI Usage

```bash
valayam scan --target https://api.example.com --template schema-drift-audit.yaml
```
