# Cloud & Container Security Audit Plugin (`cloud-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Cloud Infrastructure & Container Security  

## Description
The `cloud-audit` plugin detects exposed cloud metadata endpoints and unsecured container management services on target hosts. It probes for exposed unauthenticated Docker Engine daemon REST sockets (`/containers/json`), Kubernetes Kubelet endpoints (`/pods`, `:10250`), and cloud metadata APIs (AWS IMDSv1/v2, GCP Metadata, Azure Instance Metadata Service).

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `BaseURL` | `string` | **Yes** | Host or cluster base URL to probe for container and cloud interfaces. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier containing `docker`, `container`, or `cloud`. |
| `info.name` | `string` | No | Display name of the audit check. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `provider` | `string` | `""` | Target cloud provider (`"aws"`, `"gcp"`, `"azure"`). |
| `regions` | `array<string>` | `[]` | List of target cloud regions to query. |

## Tested Exposure Points
- **Docker Socket API (`/containers/json`)**: Critical container escape and root-level host execution risk.
- **Kubelet Unauthenticated API (`/pods`)**: Read/write access to Kubernetes cluster pods and secrets.
- **Cloud Metadata Services**: Unrestricted SSRF endpoints leaking IAM instance role temporary credentials.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if exposed cloud/container management services are discovered.
- `findings`: Array with exposed endpoints, CVSS scores, and network firewall isolation recommendations.

## Sample Template (`cloud-docker-audit.yaml`)

```yaml
id: cloud-docker-socket-exposure
info:
  name: Unauthenticated Docker Daemon API Exposure
  author: SecurityTeam
  severity: Critical
  description: Checks if the Docker Engine HTTP API is publicly accessible without TLS authentication.
  solution: Bind Docker socket to unix:///var/run/docker.sock or require mutual TLS authentication.
```

## CLI Usage

```bash
valayam scan --target https://node.example.com:2375 --template cloud-docker-audit.yaml
```
