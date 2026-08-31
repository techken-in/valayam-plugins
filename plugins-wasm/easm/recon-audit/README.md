# External Attack Surface Management & Recon Plugin (`recon-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** EASM & Reconnaissance  

## Description
The `recon-audit` plugin executes External Attack Surface Management (EASM) scans. It queries Certificate Transparency (CT) logs (`crt.sh`), discovers subdomains, tests for dangling DNS records vulnerable to Subdomain Takeover (AWS S3, GitHub Pages, Heroku, Azure, CloudFront), and detects unmapped exposed web assets.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `TARGET_HOST` / `TARGET_URL` | `string` | **Yes** | Domain name or hostname to enumerate (e.g. `example.com`). |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | **Yes** | Identifier prefixed with: `easm`, `ct_log_audit`, `subdomain_takeover`, `drift_detect`. |
| `info.name` | `string` | No | Display name of the recon check. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Enable/disable the EASM recon scanner. |
| `timeout_ms` | `u32` | `10000` | DNS and HTTP probe timeout in milliseconds. |
| `severity_threshold` | `string` | `"medium"` | Minimum reporting severity threshold. |

## Sub-Modules
- **`ct_log_audit`**: Extracts issued TLS certificates from public Certificate Transparency logs to discover unindexed hostnames.
- **`subdomain_takeover`**: Inspects CNAME pointers for orphaned SaaS services (AWS S3, Shopify, Fastly, Azure Traffic Manager).
- **`easm`**: Aggregates exposed ports, protocols, and shadow cloud assets.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if dangling DNS records or shadow subdomains are identified.
- `findings`: Array with discovered subdomains, takeover proofs, and DNS cleanup recommendations.

## Sample Template (`subdomain-takeover-check.yaml`)

```yaml
id: subdomain_takeover-s3-github
info:
  name: Dangling Subdomain Takeover Detection
  author: SecurityTeam
  severity: High
  description: Scans target domains for CNAME records pointing to unclaimed cloud storage buckets and static hosts.
  solution: Remove stale DNS records or claim the orphaned cloud resources.
```

## CLI Usage

```bash
valayam scan --target example.com --template subdomain-takeover-check.yaml
```
