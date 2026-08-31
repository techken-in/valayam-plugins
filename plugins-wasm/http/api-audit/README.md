# API Audit Plugin (`api-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** HTTP & Web API Security  

## Description
The `api-audit` plugin executes comprehensive HTTP/API vulnerability scanning based on structured template definitions. It handles multi-step HTTP requests, path parameter interpolation (`{{BaseURL}}`, `{{Hostname}}`), header injection, raw HTTP requests, status code verification, and multi-pattern matching (words, regex, status codes).

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `TARGET_URL` / `BaseURL` | `string` | **Yes** | The base target URL to scan (e.g. `https://api.example.com`). |
| `Hostname` | `string` | No | Extracted host derived automatically from `BaseURL`. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | **Yes** | Unique identifier for the template. |
| `info.name` | `string` | No | Human-readable name of the vulnerability check. |
| `info.severity` | `string` | No | Severity level (`Critical`, `High`, `Medium`, `Low`, `Info`). |
| `requests` / `http` | `array` | **Yes** | Array of HTTP request definitions to execute. |
| `requests[].method` | `string` | No | HTTP Method (`GET`, `POST`, `PUT`, `DELETE`, etc. Default: `GET`). |
| `requests[].path` | `string` / `array` | No | URL path relative to `BaseURL` (e.g. `/api/v1/users`). |
| `requests[].raw` | `array<string>` | No | Raw HTTP request string lines for custom payload injection. |
| `requests[].headers` | `map<string, string>`| No | Custom request headers sent with the request. |
| `requests[].body` | `string` | No | Request body payload for `POST`/`PUT` requests. |
| `requests[].matchers` | `array` | No | Matchers evaluating whether the endpoint is vulnerable. |
| `requests[].matchers[].type` | `string` | No | Matcher type: `word`, `regex`, `status`. |
| `requests[].matchers[].words` | `array<string>`| No | Words to match in response body or headers. |
| `requests[].matchers[].regex` | `array<string>`| No | Regular expressions to evaluate against response content. |
| `requests[].matchers[].status`| `array<integer>`| No | Expected HTTP status codes (e.g. `[200, 302]`). |
| `requests[].matchers[].part` | `string` | No | Response component to test: `body`, `header`, `all`. |
| `requests[].matchers[].condition` | `string` | No | Boolean logic: `and`, `or` (Default: `or`). |
| `stop-at-first-match` | `boolean` | No | Stop testing remaining requests once a match is found. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `fuzz_depth` | `u32` | `3` | Maximum parameter depth for recursive fuzzing. |
| `headers` | `map<string, string>` | `{}` | Global default headers injected into all requests. |
| `stop_on_first_match` | `bool` | `false` | Global flag to halt execution on first positive finding. |

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `bool` — Indicates if any finding was triggered.
- `count`: `usize` — Number of identified vulnerabilities.
- `findings`: Array of `Finding` objects (`template_id`, `template_name`, `severity`, `target`, `matched_at`, `description`, `solution`, `extracted_data`, `metadata`).

## Sample Template (`api-audit-example.yaml`)

```yaml
id: api-unauthenticated-user-dump
info:
  name: Unauthenticated API User Data Exposure
  author: SecurityTeam
  severity: High
  description: Detects unprotected REST endpoints exposing sensitive user lists.
  solution: Enforce bearer token authentication on all /api/v1/ endpoints.

requests:
  - method: GET
    path:
      - "{{BaseURL}}/api/v1/users"
      - "{{BaseURL}}/api/v2/users"
    headers:
      Accept: application/json
    matchers:
      - type: status
        status:
          - 200
      - type: word
        words:
          - '"email":'
          - '"password_hash":'
        condition: and
        part: body
```

## CLI Usage

```bash
# Scan target with specific YAML template and API audit WASM plugin
valayam scan --target https://api.example.com --template api-unauthenticated-user-dump.yaml

# Standalone execution via plugin harness
valayam plugin run ./api-audit.wasm '{"template": {"id": "test", "requests": [{"method": "GET", "path": ["{{BaseURL}}/api/health"]}]}, "context": {"TARGET_URL": "https://api.example.com"}}'
```
