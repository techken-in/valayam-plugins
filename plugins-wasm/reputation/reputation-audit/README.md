# IP & Domain Reputation Audit Plugin (`reputation-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Threat Intelligence & IP Reputation  

## Description
The `reputation-audit` plugin checks target IP addresses and domain hostnames against global threat intelligence feeds, DNSBL blacklists, and blocklists. It cross-references target IPs with Spamhaus DROP/EDROP CIDR ranges, Spamcop, Barracuda Central, and known malicious botnet command-and-control (C2) / phishing databases.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `TARGET_HOST` / `TARGET_URL` | `string` | **Yes** | IP address or hostname to evaluate against threat reputation lists. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier (e.g. `ip-reputation-check`). |
| `info.name` | `string` | No | Display name of the check. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Enable/disable threat reputation queries. |
| `timeout_ms` | `u32` | `10000` | DNS query and blocklist lookup timeout in milliseconds. |
| `severity_threshold` | `string` | `"medium"` | Minimum reporting severity threshold. |

## Consulted Blocklists & Threat Feeds
- **Spamhaus DROP / EDROP**: Don't Route Or Peer hijacked IP blocks.
- **DNSBL Feeds**: `zen.spamhaus.org`, `b.barracudacentral.org`, `bl.spamcop.net`.
- **Known Malicious IOCs**: Curated list of high-confidence phishing and malware drop domains.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if the target is listed on blacklists or matched against malicious CIDRs.
- `findings`: Array with listing details, listing reason, and delisting procedures.

## Sample Template (`reputation-audit.yaml`)

```yaml
id: ip-reputation-blacklist-check
info:
  name: IP & Domain Blacklist Reputation Check
  author: SecurityTeam
  severity: High
  description: Verifies whether the target IP or domain is listed on Spamhaus or major DNSBL blocklists.
  solution: Investigate host for compromised accounts or malware and submit delisting requests.
```

## CLI Usage

```bash
valayam scan --target 198.51.100.24 --template reputation-audit.yaml
```
