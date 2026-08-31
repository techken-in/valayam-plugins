# GraphQL Security Audit Plugin (`graphql-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Modern API & GraphQL Security  

## Description
The `graphql-audit` plugin detects publicly accessible GraphQL interfaces and evaluates dangerous misconfigurations such as enabled full Schema Introspection (`__schema`, `__type`), unauthenticated query execution, and endpoint exposure on standard paths (`/graphql`, `/api/graphql`, `/v1/graphql`).

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `BaseURL` / `TARGET_URL` | `string` | **Yes** | Target endpoint base URL hosting the web or API application. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier. |
| `name` / `info.name` | `string` | No | Display name of the audit check. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Enable/disable the GraphQL audit engine. |
| `timeout_ms` | `u32` | `10000` | HTTP request timeout in milliseconds. |
| `severity_threshold` | `string` | `"medium"` | Minimum reporting severity threshold. |

## Tested Exposure Points
- Introspection queries (`query { __schema { queryType { name } } }`) across `/graphql`, `/api/graphql`, `/v1/graphql`.
- Schema information leak enabling automated attack surface enumeration.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if introspection or unauthenticated GraphQL access is discovered.
- `findings`: Array with exposed endpoints, query payload, and mitigation guidance.

## Sample Template (`graphql-audit.yaml`)

```yaml
id: graphql-introspection-exposure
info:
  name: GraphQL Introspection Query Enabled
  author: SecurityTeam
  severity: High
  description: Detects public GraphQL endpoints exposing the full application data schema via introspection.
  solution: Disable schema introspection in production environments (e.g., Apollo Server introspection: false).
```

## CLI Usage

```bash
valayam scan --target https://api.example.com --template graphql-audit.yaml
```
