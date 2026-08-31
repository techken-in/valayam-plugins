# gRPC & RPC Protocol Audit Plugin (`grpc-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** RPC & Microservice Security  

## Description
The `grpc-audit` plugin audits gRPC microservices and gRPC-web gateway endpoints. It evaluates server reflection availability (`grpc.reflection.v1alpha.ServerReflection`), HTTP/2 cleartext transport (h2c), unauthenticated RPC method access, and custom protobuf payload matches via template definitions.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `BaseURL` | `string` | **Yes** | Target gRPC or gRPC-web endpoint URL. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | **Yes** | Unique template identifier. |
| `requests` | `array` | No | HTTP/2 or gRPC-web request definitions. |
| `grpc_audit` | `array` | No | gRPC-specific audit action specifications (`reflection`, `service_enum`). |
| `grpc_audit[].service` | `string` | No | Full package and service name (e.g. `user.UserService`). |
| `grpc_audit[].method` | `string` | No | Method name to query or fuzz. |
| `grpc_audit[].payload` | `string` | No | Base64-encoded or JSON representation of the protobuf message. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Enable/disable gRPC security scanning. |
| `timeout_ms` | `u32` | `10000` | gRPC RPC execution timeout in milliseconds. |
| `severity_threshold` | `string` | `"medium"` | Minimum severity threshold for reporting. |

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if gRPC reflection or unauthenticated endpoints are identified.
- `findings`: Array with exposed RPC services, method signatures, and remediation instructions.

## Sample Template (`grpc-reflection-check.yaml`)

```yaml
id: grpc-reflection-enabled
info:
  name: gRPC Server Reflection Enabled
  author: SecurityTeam
  severity: Medium
  description: Scans gRPC services to check if server reflection exposes internal protobuf definitions.
  solution: Disable server reflection in production environments.

grpc_audit:
  - service: "grpc.reflection.v1alpha.ServerReflection"
    method: "ServerReflectionInfo"
```

## CLI Usage

```bash
valayam scan --target https://grpc.example.com:50051 --template grpc-reflection-check.yaml
```
