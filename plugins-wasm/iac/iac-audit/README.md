# Infrastructure as Code Audit Plugin (`iac-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** IaC & Cloud Configuration Security  

## Description
The `iac-audit` plugin performs static security analysis on Infrastructure as Code (IaC) templates, including Terraform (`.tf`), Dockerfile, AWS CloudFormation (`.json`, `.yaml`), Kubernetes Kustomize manifests, and Helm charts. It flags overly permissive CIDR blocks (`0.0.0.0/0`), public S3 ACLs, IAM wildcard policies (`"Action": "*"`), unpinned base container images, and privileged Docker execution.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `TARGET_URL` | `string` | **Yes** | Path or URL to the IaC repository or template folder. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier. |
| `info.name` | `string` | No | Display name of the check. |

### 3. Plugin Configuration (`PluginConfig` / `IacAuditConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `check_terraform` | `bool` | `true` | Enable Terraform (.tf) file inspection. |
| `check_dockerfile` | `bool` | `true` | Enable Dockerfile security rules. |
| `check_cloudformation`| `bool` | `true` | Enable AWS CloudFormation template checks. |
| `check_kustomize` | `bool` | `true` | Enable Kubernetes manifest evaluation. |
| `check_helm` | `bool` | `true` | Enable Helm chart security audits. |
| `strict_mode` | `bool` | `true` | Enforce strict compliance rules. |
| `max_cidr_prefix` | `u8` | `24` | Maximum allowable CIDR prefix threshold for ingress rules. |

## Tested IaC Security Rules
- **Overly Permissive Ingress (Critical, CVSS 9.0)**: Ingress security groups allowing unrestricted access from `0.0.0.0/0`.
- **Public Storage Buckets (High, CVSS 8.0)**: S3 bucket configurations with `public-read` or `public-read-write` ACLs.
- **IAM Admin Wildcards (High, CVSS 8.5)**: IAM policies with `"Action": "*"` and `"Resource": "*"`.
- **Insecure Dockerfiles (Medium, CVSS 6.5)**: Running containers as `root` or using `:latest` tags.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if IaC misconfigurations are detected.
- `findings`: Array with file name, line numbers, matched pattern, CVSS score, and Terraform/Dockerfile remediation snippets.

## Sample Template (`iac-security-audit.yaml`)

```yaml
id: iac-terraform-misconfiguration-audit
info:
  name: Terraform & CloudFormation Security Audit
  author: SecurityTeam
  severity: High
  description: Scans IaC templates for public security groups, open S3 buckets, and excessive IAM privileges.
  solution: Scope ingress security groups to corporate subnets and enforce least privilege IAM roles.
```

## CLI Usage

```bash
valayam scan --target ./infra/terraform --template iac-security-audit.yaml
```
